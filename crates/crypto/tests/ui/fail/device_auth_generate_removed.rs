// SPDX-License-Identifier: AGPL-3.0-only
// PS-750 (AUD-NOD H1, security-lead finding R1 on PS-743): `DeviceAuthKey`
// has no OS-only constructor any more. A key of the type is made only by
// `generate_hedged` (hedged with the profile's `HK`) or `open_sealed` (the
// stored key); the old `generate` does not exist.
use pigeon_crypto::device_auth::DeviceAuthKey;

fn main() {
    let _ = DeviceAuthKey::generate();
}
