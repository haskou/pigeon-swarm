// SPDX-License-Identifier: AGPL-3.0-only
// The identity public key stays a type of `pigeon-crypto`: its curve key and
// the raw signature check are crate-private.
use pigeon_crypto::identity::IdentityPublicKey;

fn crate_only(key: &IdentityPublicKey) {
    let _ = key.curve_key();
    let _ = key.verify_xeddsa(b"", &[0_u8; 64]);
}

fn main() {
    let _ = crate_only;
}
