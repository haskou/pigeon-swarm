// SPDX-License-Identifier: AGPL-3.0-only
//! The device auth key of an unlocked profile is
//! hedged with the client hedge key `HK` of its root key and with the process
//! context (ADR 0013 row 9, section 3.2). Here, inside `local_protection`,
//! because the tests need a real root key; the known-answer test of the
//! derivation is in `crate::device_auth`.
//!
//! Real HKDF-SHA-256 and real libsignal `XEdDSA`; the planted `R` is the
//! constant generator of ADR 0013 rule 3.8.2.

use pigeon_proto::session_binding::SESSION_BINDING_DOMAIN;

use super::RootKey;
use super::hedge_key::HedgeKey;
use crate::clock::Clock;
use crate::clock::tests::clock_at_millis;
use crate::device::DeviceId;
use crate::device_auth::{
    DEVICE_KEY_LEN, DeviceAuthKey, DeviceAuthPublicKey, DeviceAuthSignature, fill_hedged,
};
use crate::error::RecordError;
use crate::identity_records::device_list::DeviceSet;
use crate::random::AbortingRng;
use crate::random::HedgeDomain;
use crate::random::process_context::{ProcessContext, ProcessState};
use crate::random::tests::{derive_with, with_planted_r};
use crate::secret::Secret;
use pigeon_keys::curve::CurvePrivateKey;

const START_MILLIS: u64 = 1_792_800_000_123;

/// A device key block made by the row 9 derivation with the process state
/// given: the same block `DeviceAuthKey::generate_hedged` fills, with a state
/// of the test's own (its start time and counter). Held as the crate's plain
/// private key, because only `generate_hedged` and `open_sealed` build a
/// `DeviceAuthKey`.
fn hedged_in(state: &ProcessState, root_key: &RootKey, clock: &dyn Clock) -> CurvePrivateKey {
    let mut secret = Secret::zeroed();
    fill_hedged(state, root_key, clock, secret.fill_in_place()).expect("hedged block");
    CurvePrivateKey::new(secret)
}

/// The device public key of a hedged block.
fn public_of(key: &CurvePrivateKey) -> DeviceAuthPublicKey {
    let public = key.public_key().expect("public");
    DeviceAuthPublicKey::from_serialized(&public.serialize()).expect("canonical")
}

/// Wiring: a hedged key is exactly the row 9 derivation of the root key's
/// `HK`, the drawn `R` and the process context (start time ‖ counter of the
/// device-key domain), with nothing else in the inputs.
#[test]
fn a_hedged_key_is_the_row_9_derivation_of_the_hedge_key_and_the_process_context() {
    let root_key = RootKey::generate(None);
    let hedge_key = HedgeKey::derive(&root_key).expect("hkdf");
    let r = [0x3a_u8; 32];
    let state = ProcessState::new();
    let clock = clock_at_millis(START_MILLIS);
    let (first, second) = with_planted_r(r, || {
        (
            hedged_in(&state, &root_key, &clock),
            hedged_in(&state, &root_key, &clock),
        )
    });
    for (key, counter) in [(&first, 0_u64), (&second, 1)] {
        let context = ProcessContext::from_parts(START_MILLIS, counter);
        let expected: [u8; DEVICE_KEY_LEN] = derive_with(
            &r,
            HedgeDomain::DeviceAuthKey,
            hedge_key.test_bytes(),
            &[],
            &[&context.to_bytes()],
        );
        assert_eq!(key.expose(), &expected, "counter {counter}");
    }
}

/// ADR 0013 section 3.2 with a generator stuck on one `R`: each profile
/// still gets its own key (a function of its `HK`), never `R` itself, and
/// the key works for signing.
#[test]
fn a_constant_generator_still_gives_each_profile_its_own_key() {
    let first_root = RootKey::generate(None);
    let second_root = RootKey::generate(None);
    let r = [0x77_u8; 32];
    let clock = clock_at_millis(START_MILLIS);
    let (first, second) = with_planted_r(r, || {
        // Two processes in the same state (counter 0 each), so only the root
        // key tells them apart.
        (
            hedged_in(&ProcessState::new(), &first_root, &clock),
            hedged_in(&ProcessState::new(), &second_root, &clock),
        )
    });
    assert_ne!(first.expose(), second.expose(), "another root key");
    assert_ne!(first.expose(), &r, "never the generator output");
    let message = [SESSION_BINDING_DOMAIN.as_bytes(), b"challenge"].concat();
    let signature =
        DeviceAuthSignature::from_bytes(&first.sign(&message, &mut AbortingRng).expect("sign"))
            .expect("64 bytes");
    assert_eq!(
        public_of(&first).verify(SESSION_BINDING_DOMAIN, b"challenge", &signature),
        Ok(())
    );
}

/// The same seed gives the same root key and `HK`; with
/// a constant `R` two device keys made by one process still differ, because
/// the counter is in the context.
#[test]
fn two_drafts_in_one_process_give_distinct_device_keys_under_a_constant_r() {
    let root_key = RootKey::generate(None);
    let state = ProcessState::new();
    let clock = clock_at_millis(START_MILLIS);
    let (first, second) = with_planted_r([0x77; 32], || {
        (
            hedged_in(&state, &root_key, &clock),
            hedged_in(&state, &root_key, &clock),
        )
    });
    assert_ne!(first.expose(), second.expose());
}

/// After a restart the counter starts again at 0, but the
/// start time differs, so the key of the same `HK` and the same constant `R`
/// differs too.
#[test]
fn two_start_times_give_distinct_device_keys_under_a_constant_r() {
    let root_key = RootKey::generate(None);
    let (first, restarted) = with_planted_r([0x77; 32], || {
        (
            hedged_in(
                &ProcessState::new(),
                &root_key,
                &clock_at_millis(START_MILLIS),
            ),
            hedged_in(
                &ProcessState::new(),
                &root_key,
                &clock_at_millis(START_MILLIS + 60_000),
            ),
        )
    });
    assert_ne!(first.expose(), restarted.expose());
}

/// At the device list: a list that revoked the first draft's key accepts the second draft's
/// key. Without the context the second key would be the first one again, and `add` would
/// refuse it (`DeviceKeyKnown`).
#[test]
fn a_second_draft_key_is_not_known_to_a_list_that_revoked_the_first() {
    let root_key = RootKey::generate(None);
    let state = ProcessState::new();
    let clock = clock_at_millis(START_MILLIS);
    let (first, second) = with_planted_r([0x77; 32], || {
        (
            hedged_in(&state, &root_key, &clock),
            hedged_in(&state, &root_key, &clock),
        )
    });
    let device_id = DeviceId::new(1).expect("device id");
    let first_public = public_of(&first);
    let mut devices = DeviceSet::new();
    devices.add(device_id, first_public).expect("first key");
    devices.revoke(&first_public).expect("revoke");
    assert_eq!(
        devices.add(device_id, first_public),
        Err(RecordError::DeviceKeyKnown),
        "a revoked key never comes back"
    );
    assert_eq!(devices.add(device_id, public_of(&second)), Ok(()));
}

/// The public entry point reads the process state of the product: with a
/// constant `R`, two calls give two keys.
#[test]
fn the_public_constructor_counts_in_the_process_state() {
    let root_key = RootKey::generate(None);
    let clock = clock_at_millis(START_MILLIS);
    let (first, second) = with_planted_r([0x77; 32], || {
        (
            DeviceAuthKey::generate_hedged(&root_key, &clock).expect("key"),
            DeviceAuthKey::generate_hedged(&root_key, &clock).expect("key"),
        )
    });
    assert_ne!(first.expose(), second.expose());
}

/// With a working generator, two hedged keys of one profile differ.
#[test]
fn hedged_keys_of_one_profile_differ_with_a_working_generator() {
    let root_key = RootKey::generate(None);
    let clock = clock_at_millis(START_MILLIS);
    let first = DeviceAuthKey::generate_hedged(&root_key, &clock).expect("key");
    let second = DeviceAuthKey::generate_hedged(&root_key, &clock).expect("key");
    assert_ne!(first.expose(), second.expose());
}
