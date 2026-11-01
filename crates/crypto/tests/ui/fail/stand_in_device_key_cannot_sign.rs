// SPDX-License-Identifier: AGPL-3.0-only
// PS-750: a stand-in device key is only a public key; its private half was
// dropped inside the crate, so there is nothing that signs for it.
use pigeon_crypto::device_auth::DeviceAuthPublicKey;

fn main() {
    let stand_in = DeviceAuthPublicKey::stand_in().unwrap();
    let _ = stand_in.sign(b"challenge");
}
