// SPDX-License-Identifier: AGPL-3.0-only
// The identity private key stays a type of `pigeon-crypto`: its derivation,
// its curve key and its copy are crate-private, so no other crate builds an
// identity key from chosen bytes or reads the scalar.
use pigeon_crypto::identity::IdentityPrivateKey;

fn crate_only(key: &IdentityPrivateKey) {
    let _ = IdentityPrivateKey::derive_from_seed(&[0_u8; 64]);
    let _ = key.curve_key();
    let _ = key.duplicate();
}

fn main() {
    let _ = crate_only;
}
