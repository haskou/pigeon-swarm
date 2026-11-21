// SPDX-License-Identifier: AGPL-3.0-only
//! The error class of each refusal a real input produces when a session starts
//! or seals: a one-time prekey the node handed out in a form the crate refuses
//! (ADR 0014 section 2.6 rule 4, ADR 0001 section 2.9), and a seal on a session
//! that holds no state yet. Real libsignal sessions and real keys; no doubles.

use pigeon_proto::directory::OneTimePrekey;

use super::*;
use crate::mothers;
use crate::prekeys::MAX_PREKEY_ID;
use crate::session::fixture::{Party, Published, clock, receive_first};

fn alice_and_bob() -> (Party, Party) {
    (
        Party::of(mothers::provisioning_a(), 1),
        Party::of(mothers::provisioning_b(), 2),
    )
}

/// Alice starts a session with Bob from Bob's verified bundle and `one_time`
/// in place of the one-time prekey the node handed out.
fn initiate_with(
    alice: &Party,
    bob: &Party,
    published: &Published,
    one_time: &OneTimePrekey,
) -> Result<Session, CryptoError> {
    Session::initiate_to_device_with_registration_id(
        &alice.identity,
        &alice.keys,
        alice.device_id,
        RegistrationId::generate(),
        &bob.contact,
        &published.bundle,
        Some(one_time),
        clock(),
    )
}

/// The one-time prekey Bob published, with another id.
fn with_id(published: &Published, id: u32) -> OneTimePrekey {
    OneTimePrekey {
        id,
        ..published.one_time.expect("one one-time prekey")
    }
}

/// The one-time prekey Bob published, with its key bytes changed by `edit`.
fn with_key(published: &Published, edit: impl FnOnce(&mut [u8])) -> OneTimePrekey {
    let mut prekey = published.one_time.expect("one one-time prekey");
    edit(&mut prekey.public_key);
    prekey
}

/// Ids `0` and `MAX_PREKEY_ID + 1` lie outside `1..=MAX_PREKEY_ID`: the start
/// answers `InvalidBundle` and returns no session. The same key under ids `1`
/// and `MAX_PREKEY_ID` starts one.
#[test]
fn initiate_with_a_one_time_prekey_id_outside_the_range_is_an_invalid_bundle() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();

    for id in [0, MAX_PREKEY_ID + 1] {
        assert_eq!(
            initiate_with(&alice, &bob, &published, &with_id(&published, id)).err(),
            Some(CryptoError::InvalidBundle),
            "id {id}"
        );
    }
    for id in [1, MAX_PREKEY_ID] {
        assert!(
            initiate_with(&alice, &bob, &published, &with_id(&published, id)).is_ok(),
            "id {id}"
        );
    }
}

/// A one-time prekey whose key is not canonical (bit 255 of `u` set, the
/// second encoding libsignal alone reads; or another type byte) answers
/// `InvalidBundle` and returns no session. The key as published starts one.
#[test]
fn initiate_with_a_non_canonical_one_time_prekey_is_an_invalid_bundle() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let bit_255_set = with_key(&published, |key| key[32] |= 0x80);
    let other_type_byte = with_key(&published, |key| key[0] = 0x06);

    for (prekey, case) in [
        (bit_255_set, "bit 255 set"),
        (other_type_byte, "type byte 0x06"),
    ] {
        assert_eq!(
            initiate_with(&alice, &bob, &published, &prekey).err(),
            Some(CryptoError::InvalidBundle),
            "{case}"
        );
    }
    let as_published = published.one_time.expect("one one-time prekey");
    assert!(initiate_with(&alice, &bob, &published, &as_published).is_ok());
}

/// A session that holds no state yet (Bob accepted, no first message bound
/// into it): libsignal's `message_encrypt` finds no record and answers
/// `SessionNotFound`, which `map_protocol_error` reads as `DecryptionFailed`.
/// The session a bound first message gives Bob seals.
#[test]
fn encrypt_on_a_session_with_no_state_maps_session_not_found_to_decryption_failed() {
    let (alice, bob) = alice_and_bob();
    let published = bob.publish();
    let mut accepted = Session::accept_from_device(
        &bob.identity,
        &bob.keys,
        &published.private,
        &alice.peer(),
        clock(),
    )
    .expect("accept");

    assert_eq!(
        accepted.encrypt(b"no state").err(),
        Some(CryptoError::DecryptionFailed)
    );

    let mut at_alice = alice.initiate(&bob, &published, clock());
    let first = alice.send_first(&mut at_alice, b"hello");
    let mut bound = receive_first(&bob, &published.private, &alice, &Vec::new(), &first)
        .expect("binds")
        .session;
    assert!(bound.encrypt(b"reply").is_ok());
}
