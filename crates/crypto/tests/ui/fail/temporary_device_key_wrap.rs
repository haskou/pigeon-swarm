// SPDX-License-Identifier: AGPL-3.0-only
// PS-750: only a `DeviceAuthKey` can be sealed for the store. The temporary
// device key of a linking invitation has no wrap of its own, and the device
// key wrap does not accept it.
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_records::linking_bundle::temporary_device_key::TemporaryDeviceAuthKey;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::registration_id::RegistrationId;

fn seal_as_device_key(
    key: &TemporaryDeviceAuthKey,
    root_key: &RootKey,
    registration_id: RegistrationId,
) {
    let _ = DeviceAuthKey::wrap(key, root_key, registration_id);
}

fn seal_by_method(
    key: &TemporaryDeviceAuthKey,
    root_key: &RootKey,
    registration_id: RegistrationId,
) {
    let _ = key.wrap(root_key, registration_id);
}

fn main() {
    let _ = (seal_as_device_key, seal_by_method);
}
