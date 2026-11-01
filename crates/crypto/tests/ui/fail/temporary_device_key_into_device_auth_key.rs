// SPDX-License-Identifier: AGPL-3.0-only
// PS-750: the temporary device key of a linking invitation is never a
// device's key. There is no `From` or `Into` into `DeviceAuthKey`, and the
// field of either type is out of reach, so no path turns one into the other.
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity_records::linking_bundle::temporary_device_key::TemporaryDeviceAuthKey;

fn into(key: TemporaryDeviceAuthKey) -> DeviceAuthKey {
    key.into()
}

fn from(key: TemporaryDeviceAuthKey) -> DeviceAuthKey {
    DeviceAuthKey::from(key)
}

fn field(key: &TemporaryDeviceAuthKey) {
    let _ = &key.0;
}

fn main() {
    let _ = (into, from, field);
}
