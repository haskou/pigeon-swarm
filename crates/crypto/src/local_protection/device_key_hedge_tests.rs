// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-238: the device auth key of an unlocked profile is hedged with the
//! client hedge key `HK` of its root key (ADR 0013 row 9, section 3.2). Here,
//! inside `local_protection`, because the tests need a real root key; the
//! known-answer test of the derivation is in `crate::device_auth`.
//!
//! Real HKDF-SHA-256 and real libsignal `XEdDSA`; the planted `R` is the
//! constant generator of ADR 0013 rule 3.8.2.

use super::RootKey;
use super::hedge_key::HedgeKey;
use crate::device_auth::{DEVICE_KEY_LEN, DeviceAuthKey};
use crate::random::{
    self,
    tests::{derive_with, with_planted_r},
};

/// Wiring: a hedged key is exactly the row 9 derivation of the root key's
/// `HK` and the drawn `R`, with nothing else in the inputs.
#[test]
fn a_hedged_key_is_the_row_9_derivation_of_the_root_keys_hedge_key() {
    let root_key = RootKey::generate(None);
    let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
    let r = [0x3a_u8; 32];
    let key = with_planted_r(r, || DeviceAuthKey::generate_hedged(&root_key)).expect("key");
    let expected: [u8; DEVICE_KEY_LEN] = derive_with(
        &r,
        random::DEVICE_AUTH_KEY_DOMAIN,
        hedge_key.expose(),
        &[],
        &[],
    );
    assert_eq!(key.expose(), &expected);
}

/// ADR 0013 section 3.2 with a generator stuck on one `R`: each profile
/// still gets its own key (a function of its `HK`), never `R` itself, and
/// the key works for signing.
#[test]
fn a_constant_generator_still_gives_each_profile_its_own_key() {
    let first_root = RootKey::generate(None);
    let second_root = RootKey::generate(None);
    let r = [0x77_u8; 32];
    let (first, again, second) = with_planted_r(r, || {
        (
            DeviceAuthKey::generate_hedged(&first_root).expect("key"),
            DeviceAuthKey::generate_hedged(&first_root).expect("key"),
            DeviceAuthKey::generate_hedged(&second_root).expect("key"),
        )
    });
    assert_ne!(first.expose(), second.expose(), "another root key");
    assert_eq!(first.expose(), again.expose(), "same HK, same R");
    assert_ne!(first.expose(), &r, "never the generator output");
    let public = first.public_key().expect("public");
    let signature = first.sign(b"challenge").expect("sign");
    assert_eq!(public.verify(b"challenge", &signature), Ok(()));
}

/// With a working generator, two hedged keys of one profile differ.
#[test]
fn hedged_keys_of_one_profile_differ_with_a_working_generator() {
    let root_key = RootKey::generate(None);
    let first = DeviceAuthKey::generate_hedged(&root_key).expect("key");
    let second = DeviceAuthKey::generate_hedged(&root_key).expect("key");
    assert_ne!(first.expose(), second.expose());
}
