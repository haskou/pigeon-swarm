// SPDX-License-Identifier: AGPL-3.0-only
use pigeon_crypto::device_auth::DeviceAuthKey;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::seed::Seed;

fn main() {
    // No field, getter, `AsRef` or `Deref` hands out the bytes of a secret.
    fn peek(seed: &Seed, identity: &IdentityPrivateKey, device: &DeviceAuthKey) {
        let _ = &seed.0;
        let _ = &identity.0;
        let _ = &device.0;
        let _: &[u8] = seed.as_ref();
    }
    let _ = peek;
}
