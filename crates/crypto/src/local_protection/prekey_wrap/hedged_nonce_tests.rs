// SPDX-License-Identifier: AGPL-3.0-only
//! The seal nonce of the private prekeys is hedged with `HK`
//! (ADR 0013 row 24, rule 3.8.2). Real AES-256-GCM, real libsignal prekeys.

use std::sync::Arc;

use super::*;
use crate::clock::tests::{FixedClock, clock_at_millis};
use crate::random::tests::{counting, derive_pieces_with, kat, with_planted_r};
use crate::seed::Seed;
use crate::test_directory::offer_holding;

use super::super::hedge_key::HedgeKey;

fn registration_id() -> RegistrationId {
    RegistrationId::new(4242).expect("valid")
}

fn device() -> DeviceId {
    DeviceId::new(2).expect("valid")
}

fn clock() -> Arc<FixedClock> {
    Arc::new(clock_at_millis(1_700_000_000_000))
}

/// Real prekeys for device 2 with one one-time prekey.
fn real_prekeys() -> PrivatePrekeys {
    let identity = Seed::from_provisioning(
        b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01",
    )
    .expect("seed")
    .identity()
    .expect("identity");
    offer_holding(&identity, device(), registration_id(), &*clock(), 0).1
}

fn nonce_of(sealed: &[u8]) -> [u8; NONCE_LEN] {
    sealed[1..=NONCE_LEN].try_into().expect("nonce")
}

fn nonce_context(associated_data: &[u8]) -> Vec<u8> {
    [
        random::length_prefix(associated_data)
            .expect("short")
            .as_slice(),
        associated_data,
    ]
    .concat()
}

/// The plaintext length of the row 24 known answer (`hedge_kat_openssl.sh`).
const ORACLE_PLAINTEXT_LEN: usize = 4956;

/// ADR 0013 rule 3.8.2: the row 24 derivation against the OpenSSL known
/// answer (`tests/vectors/hedge_kat_openssl.sh`, `R` = a0.., `HK` = 60..,
/// `X` = `u32` BE length ‖ the 4956-byte plaintext 00 01 .., AAD for
/// registration id 4242 and device 2), also checked with Python `hmac`.
#[test]
fn the_nonce_derivation_matches_its_openssl_known_answer() {
    // The oracle's input length; the derivation reads any plaintext as bytes.
    let plaintext: Vec<u8> = (0..ORACLE_PLAINTEXT_LEN)
        .map(|index| u8::try_from(index % 256).expect("byte"))
        .collect();
    let nonce: [u8; NONCE_LEN] = derive_pieces_with(
        &counting::<32>(0xa0),
        random::PRIVATE_PREKEYS_NONCE_DOMAIN,
        &counting::<32>(0x60),
        &[&plaintext],
        &[&nonce_context(&prekeys_aad(1, registration_id(), device()))],
    )
    .expect("short");
    assert_eq!(nonce, kat::<NONCE_LEN>("private-prekeys-nonce"));
}

/// Wiring: the nonce in a record is the hedged derivation of the root key's
/// `HK`, the length-prefixed plaintext and the record's AAD.
#[test]
fn the_nonce_of_a_record_is_the_hedged_derivation_of_its_plaintext_and_aad() {
    let root_key = RootKey::generate(None);
    let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
    let prekeys = real_prekeys();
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

/// ADR 0013 section 3.2 at the record level: a generator stuck on one `R`
/// repeats a nonce only for the same prekeys, device and root key (then the
/// whole record is the same, which leaks nothing).
#[test]
fn a_constant_generator_repeats_a_nonce_only_for_the_same_input() {
    let root_key = RootKey::generate(None);
    let other_root = RootKey::generate(None);
    let prekeys = real_prekeys();
    let other_prekeys = real_prekeys();
    // The same plaintext for another device id: only the AAD differs.
    let sealed = prekeys.seal(&root_key).expect("seal");
    let mut on_other_device =
        PrivatePrekeys::open(&root_key, &sealed, registration_id(), device()).expect("open");
    on_other_device.device_id = DeviceId::new(3).expect("valid");
    assert_eq!(
        on_other_device.encode().expect("encodes"),
        prekeys.encode().expect("encodes")
    );
    let (same_1, same_2, another_plaintext, another_device, another_root) =
        with_planted_r([0x77; 32], || {
            (
                prekeys.seal(&root_key).expect("seal"),
                prekeys.seal(&root_key).expect("seal"),
                other_prekeys.seal(&root_key).expect("seal"),
                on_other_device.seal(&root_key).expect("seal"),
                prekeys.seal(&other_root).expect("seal"),
            )
        });
    assert_eq!(same_1, same_2, "same input, same record");
    assert_ne!(
        nonce_of(&same_1),
        nonce_of(&another_plaintext),
        "other prekeys"
    );
    assert_ne!(
        nonce_of(&same_1),
        nonce_of(&another_device),
        "another device"
    );
    assert_ne!(
        nonce_of(&same_1),
        nonce_of(&another_root),
        "another root key"
    );
}
