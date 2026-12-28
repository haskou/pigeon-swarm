// SPDX-License-Identifier: AGPL-3.0-only
// The device key signs under no domain of the identity key (E0308).
// `sign_for_tests` has the parameters of the crate-private `sign` it calls.
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_proto::identity_records::DEVICE_LIST_DOMAIN;

fn main() {
    fn sign(key: &DeviceAuthKey) {
        let _ = key.sign_for_tests(DEVICE_LIST_DOMAIN, b"fields");
    }
    let _ = sign;
}
