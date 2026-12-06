// SPDX-License-Identifier: AGPL-3.0-only
//! The seal nonce of the private prekeys is hedged with `HK`
//! (ADR 0013 row 24, rule 3.8.2). Real AES-256-GCM, real libsignal prekeys.

use super::tests::{device, prekeys_holding, registration_id};
use super::*;
use crate::random::tests::{derive_pieces_with, with_planted_r};
use crate::test_support::nonce_context;

use super::super::hedge_key::HedgeKey;

fn nonce_of(sealed: &[u8]) -> [u8; NONCE_LEN] {
    sealed[1..=NONCE_LEN].try_into().expect("nonce")
}

/// Wiring: the nonce in a record is the hedged derivation of the root key's
/// `HK`, the length-prefixed plaintext and the record's AAD.
#[test]
fn the_nonce_of_a_record_is_the_hedged_derivation_of_its_plaintext_and_aad() {
    let root_key = RootKey::generate(None);
    let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
    let (_, prekeys) = prekeys_holding(1);
    let r = [0x3a_u8; 32];
    let sealed = with_planted_r(r, || prekeys.seal(&root_key)).expect("seal");
    let plaintext = prekeys.encode().expect("encodes");
    let expected: [u8; NONCE_LEN] = derive_pieces_with(
        &r,
        random::PRIVATE_PREKEYS_NONCE_DOMAIN,
        hedge_key.expose(),
        &[&plaintext],
        &[&nonce_context(&prekeys_aad(
            FORMAT_VERSION,
            registration_id(),
            device(),
        ))],
    )
    .expect("short");
    assert_eq!(nonce_of(&sealed), expected);
}
