// SPDX-License-Identifier: AGPL-3.0-only
// PS-117: the bytes of a `DeviceAuthKey` leave the type only sealed under the
// root key (`DeviceAuthKey::wrap`). Every crate-private way to read or build
// the key block is out of reach of a caller, and so is the field itself.
use pigeon_crypto::device_auth::DeviceAuthKey;

fn main() {
    let mut key = DeviceAuthKey::generate().unwrap();
    let _ = key.expose();
    let _ = key.fill_in_place();
    let _ = DeviceAuthKey::zeroed();
    let _ = &key.0;
}
