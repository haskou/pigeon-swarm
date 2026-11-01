// SPDX-License-Identifier: AGPL-3.0-only
// PS-117: the bytes of a `DeviceAuthKey` leave the type only sealed under the
// root key (`DeviceAuthKey::wrap`). Every crate-private way to read the key
// block is out of reach of a caller, and so is the field itself; since PS-750
// the writable block (`fill_in_place`) and the all-zero key (`zeroed`) do not
// exist at all.
use pigeon_crypto::device_auth::DeviceAuthKey;

fn reach_the_block(key: &mut DeviceAuthKey) {
    let _ = key.expose();
    let _ = key.fill_in_place();
    let _ = DeviceAuthKey::zeroed();
    let _ = &key.0;
}

fn main() {
    let _ = reach_the_block;
}
