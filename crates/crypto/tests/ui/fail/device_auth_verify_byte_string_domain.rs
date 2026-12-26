// SPDX-License-Identifier: AGPL-3.0-only
// A device signature is checked under a typed domain, never a byte string
// (E0308).
use pigeon_crypto::device_auth::{DeviceAuthPublicKey, DeviceAuthSignature};

fn main() {
    fn verify(key: &DeviceAuthPublicKey, signature: &DeviceAuthSignature) {
        let _ = key.verify(b"pigeon.session-binding.v1", b"fields", signature);
    }
    let _ = verify;
}
