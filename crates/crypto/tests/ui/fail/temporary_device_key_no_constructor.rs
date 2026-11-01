// SPDX-License-Identifier: AGPL-3.0-only
// PS-750: outside the crate nobody draws a temporary device key; only the
// temporary identity of a linking invitation holds one.
use pigeon_crypto::identity_records::linking_bundle::temporary_device_key::TemporaryDeviceAuthKey;

fn main() {
    let _ = TemporaryDeviceAuthKey::generate();
}
