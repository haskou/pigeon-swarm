// SPDX-License-Identifier: AGPL-3.0-only
// PS-420: the private prekeys leave `PrivatePrekeys` only sealed under the
// root key (`PrivatePrekeys::seal`). The public lines below compile (so the
// imports are right); every crate-private way to read, encode or build the
// plaintext, and every field, is out of reach of a caller.
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::error::LocalProtectionError;
use pigeon_crypto::local_protection::RootKey;
use pigeon_crypto::prekeys::PrivatePrekeys;
use pigeon_crypto::registration_id::RegistrationId;

fn main() {
    // Allowed: the sealed form in, the sealed form out.
    let _: fn(&PrivatePrekeys, &RootKey) -> Result<Vec<u8>, LocalProtectionError> =
        PrivatePrekeys::seal;
    let _: fn(
        &RootKey,
        &[u8],
        RegistrationId,
        DeviceId,
    ) -> Result<PrivatePrekeys, LocalProtectionError> = PrivatePrekeys::open;

    // Not allowed: the plaintext.
    fn peek(prekeys: &PrivatePrekeys) {
        let _ = prekeys.encode();
        let _ = PrivatePrekeys::decode(&[], 1, DeviceId::new(1).unwrap());
        let _ = &prekeys.signed;
        let _ = &prekeys.kyber;
        let _ = &prekeys.one_time;
        let _ = prekeys.registration_id;
    }
    let _ = peek;
}
