// SPDX-License-Identifier: AGPL-3.0-only
//! The rotation of the signed and Kyber prekeys with real PQXDH sessions
//! through the public API (ADR 0014 section 2.6.1): the rotated bundle is
//! signed at the next version, first messages to the old and to the new bundle
//! both open until the stamp plus the grace period, a replay to the old pair is
//! refused during it, and once the pair is wiped only the new bundle opens.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::device_bundle::sign_device_bundle;
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::prekeys::{PrivatePrekeys, RETIRED_STATIC_PREKEY_GRACE};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::binding::BindingError;
use pigeon_platform::clock::FixedClock;

use crate::support::{BUNDLE_VERSION, Peer, SEED_V1, SEED_V2, SEED_V3, clock, payload_of};

const CONFIRMED_AT_MS: u64 = 1_800_000_000_000;

fn at_millis(millis: u64) -> FixedClock {
    FixedClock::at(UNIX_EPOCH + Duration::from_millis(millis))
}

fn grace_millis() -> u64 {
    u64::try_from(RETIRED_STATIC_PREKEY_GRACE.as_millis()).expect("fits")
}

/// Bob before and after one rotation: Alice holds his old bundle, Carol the
/// new one, each with a first message to Bob; Bob's set is rotated and the
/// retired pair stamped at `CONFIRMED_AT_MS`.
struct Rotated {
    alice: Peer,
    bob: Peer,
    carol: Peer,
    to_old: Vec<u8>,
    to_new: Vec<u8>,
    held: PrivatePrekeys,
}

fn rotated() -> Rotated {
    let (alice, bob, carol) = (
        Peer::of(SEED_V1, 1),
        Peer::of(SEED_V2, 2),
        Peer::of(SEED_V3, 3),
    );
    let old = bob.publish(false);
    let mut alice_session = alice.initiate_to(&bob, &old).expect("initiate");
    let to_old = alice.seal_first(&mut alice_session, b"to the old bundle");

    let mut private = old.private;
    let new_public = private
        .rotate_static_prekeys(&bob.identity, &at_millis(CONFIRMED_AT_MS - 1000))
        .expect("rotated");
    let wire = sign_device_bundle(&bob.device_key, &bob.keys, BUNDLE_VERSION + 1, &new_public)
        .expect("signed at the next version");
    let new_bundle = bob.verify(&wire).expect("the rotated bundle verifies");
    let mut carol_session = Session::initiate_to_device_with_registration_id(
        &carol.identity,
        &carol.keys,
        carol.device_id,
        RegistrationId::generate(),
        &bob.contact,
        &new_bundle,
        None,
        clock(),
    )
    .expect("initiate");
    let to_new = carol.seal_first(&mut carol_session, b"to the new bundle");

    assert_eq!(private.stamp_retired(&at_millis(CONFIRMED_AT_MS)), Ok(true));
    Rotated {
        alice,
        bob,
        carol,
        to_old,
        to_new,
        held: private,
    }
}

#[test]
fn the_rotated_bundle_is_signed_at_the_next_version() {
    let bob = Peer::of(SEED_V2, 2);
    let mut private = bob.publish(false).private;
    let new_public = private
        .rotate_static_prekeys(&bob.identity, &at_millis(CONFIRMED_AT_MS))
        .expect("rotated");
    let wire = sign_device_bundle(&bob.device_key, &bob.keys, BUNDLE_VERSION + 1, &new_public)
        .expect("signed");
    let verified = bob.verify(&wire).expect("verifies");
    assert_eq!(verified.version(), BUNDLE_VERSION + 1);
    assert_eq!(
        verified
            .public_bundle(None)
            .expect("bundle")
            .to_bytes()
            .expect("bytes"),
        new_public.to_bytes().expect("bytes")
    );
}

#[test]
fn first_messages_to_the_old_and_the_new_bundle_both_open_during_the_grace_period() {
    let mut rotated = rotated();
    let end = CONFIRMED_AT_MS + grace_millis();
    assert_eq!(rotated.held.drop_retired(&at_millis(end - 1)), None);

    let old = rotated
        .bob
        .open_first(&rotated.alice, &rotated.held, &Vec::new(), &rotated.to_old)
        .expect("the old bundle opens");
    assert_eq!(payload_of(&old), b"to the old bundle");
    let new = rotated
        .bob
        .open_first(&rotated.carol, &rotated.held, &Vec::new(), &rotated.to_new)
        .expect("the new bundle opens");
    assert_eq!(payload_of(&new), b"to the new bundle");
}

#[test]
fn a_replayed_first_message_to_the_retired_pair_is_refused_during_the_grace_period() {
    let rotated = rotated();
    let bound = rotated
        .bob
        .open_first(&rotated.alice, &rotated.held, &Vec::new(), &rotated.to_old)
        .expect("the old bundle opens");
    let fresh = bound.fresh_state.expect("a new state");
    let retired = rotated.held.retired_prekey_ids().expect("retired");
    assert_eq!(fresh.signed_prekey_id(), retired.signed_prekey_id());
    assert_eq!(fresh.kyber_prekey_id(), retired.kyber_prekey_id());
    rotated.bob.seen.commit(fresh);

    assert_eq!(
        rotated
            .bob
            .open_first(&rotated.alice, &rotated.held, &Vec::new(), &rotated.to_old)
            .err(),
        Some(BindingError::Crypto(CryptoError::DuplicateMessage))
    );
}

#[test]
fn after_the_wipe_only_the_new_bundle_opens() {
    let mut rotated = rotated();
    let retired = rotated.held.retired_prekey_ids();
    let end = CONFIRMED_AT_MS + grace_millis();
    assert_eq!(rotated.held.drop_retired(&at_millis(end)), retired);

    // The wiped signed prekey is no longer held: libsignal's lookup of its id
    // fails, which the crate reports as an unusable bundle.
    assert_eq!(
        rotated
            .bob
            .open_first(&rotated.alice, &rotated.held, &Vec::new(), &rotated.to_old)
            .err(),
        Some(BindingError::Crypto(CryptoError::InvalidBundle))
    );
    let new = rotated
        .bob
        .open_first(&rotated.carol, &rotated.held, &Vec::new(), &rotated.to_new)
        .expect("the new bundle opens");
    assert_eq!(payload_of(&new), b"to the new bundle");
}
