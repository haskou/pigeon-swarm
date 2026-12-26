// SPDX-License-Identifier: AGPL-3.0-only
// The device key signs under a typed domain, never a byte string (E0308).
// `sign_for_tests` has the parameters of the crate-private `sign` it calls.
use pigeon_crypto::device_auth::DeviceAuthKey;

fn main() {
    fn sign(key: &DeviceAuthKey) {
        let _ = key.sign_for_tests(b"pigeon.session-binding.v1", b"fields");
    }
    let _ = sign;
}
