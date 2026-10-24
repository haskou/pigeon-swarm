// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-444: the one-time prekey id a first message names is read from the
//! ciphertext, without decrypting. Real PQXDH sessions through the public API,
//! real libsignal parsing, no mocks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::prekeys::{
    PrivatePrekeys, PublicBundle, generate_prekeys_with_registration_id,
    generate_static_prekeys_with_registration_id,
};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::{MAX_CIPHERTEXT_BYTES, Session, first_message_one_time_prekey_id};
use support::{SEED_V1, SEED_V2, clock, identity_of};

/// Framing tags of `framing.rs`.
const TAG_RATCHET_MESSAGE: u8 = 2;
const TAG_SESSION_STARTING_MESSAGE: u8 = 3;

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid device id")
}

fn account_of(identity: &IdentityPrivateKey) -> AccountId {
    AccountId::of(&identity.public_key().expect("public key"))
}

/// Alice's session to Bob, Bob's side ready to accept, and Bob's private
/// prekeys as published (a copy for the id lookups is the caller's job).
struct Pair {
    alice: Session,
    bob: Session,
    bob_held_ids: Vec<u32>,
}

fn pair(with_one_time_prekey: bool) -> Pair {
    let alice_identity = identity_of(SEED_V1);
    let bob_identity = identity_of(SEED_V2);
    let (bundle, private): (PublicBundle, PrivatePrekeys) = if with_one_time_prekey {
        generate_prekeys_with_registration_id(
            &bob_identity,
            device(2),
            RegistrationId::generate(),
            clock().as_ref(),
        )
    } else {
        generate_static_prekeys_with_registration_id(
            &bob_identity,
            device(2),
            RegistrationId::generate(),
            clock().as_ref(),
        )
    }
    .expect("bundle");
    let bob_held_ids = private.one_time_prekey_ids();
    let received = PublicBundle::from_bytes(&bundle.to_bytes().expect("bytes")).expect("parses");
    let alice = Session::initiate_with_registration_id(
        &alice_identity,
        device(1),
        RegistrationId::generate(),
        &account_of(&bob_identity),
        &received,
        clock(),
    )
    .expect("initiate");
    let bob = Session::accept(
        &bob_identity,
        &private,
        &account_of(&alice_identity),
        device(1),
        clock(),
    )
    .expect("accept");
    Pair {
        alice,
        bob,
        bob_held_ids,
    }
}

#[test]
fn a_first_message_names_the_one_time_prekey_of_the_bundle_it_answers() {
    let Pair {
        mut alice,
        bob_held_ids,
        ..
    } = pair(true);
    assert_eq!(bob_held_ids.len(), 1);
    let first = alice.encrypt(b"hello bob").expect("encrypt");
    assert_eq!(first[0], TAG_SESSION_STARTING_MESSAGE);
    assert_eq!(
        first_message_one_time_prekey_id(&first),
        Ok(Some(bob_held_ids[0]))
    );
}

#[test]
fn a_first_message_to_a_bundle_without_a_one_time_prekey_names_none() {
    let Pair {
        mut alice,
        bob_held_ids,
        ..
    } = pair(false);
    assert_eq!(bob_held_ids, Vec::<u32>::new());
    let first = alice.encrypt(b"hello bob").expect("encrypt");
    assert_eq!(first[0], TAG_SESSION_STARTING_MESSAGE);
    assert_eq!(first_message_one_time_prekey_id(&first), Ok(None));
}

#[test]
fn every_session_starting_message_before_the_first_reply_names_the_same_id() {
    let Pair {
        mut alice,
        bob_held_ids,
        ..
    } = pair(true);
    for round in 0..3 {
        let message = alice.encrypt(&[round; 8]).expect("encrypt");
        assert_eq!(message[0], TAG_SESSION_STARTING_MESSAGE);
        assert_eq!(
            first_message_one_time_prekey_id(&message),
            Ok(Some(bob_held_ids[0])),
            "message {round}"
        );
    }
}

#[test]
fn reading_the_id_decrypts_nothing_and_leaves_the_message_openable() {
    let Pair {
        mut alice, mut bob, ..
    } = pair(true);
    let first = alice.encrypt(b"hello bob").expect("encrypt");
    let before = first_message_one_time_prekey_id(&first);
    assert_eq!(first_message_one_time_prekey_id(&first), before);
    let opened = bob.decrypt(&first).expect("bob opens the first message");
    assert_eq!(opened.as_slice(), b"hello bob");
}

#[test]
fn a_ratchet_message_names_no_prekey_and_is_refused() {
    let Pair {
        mut alice, mut bob, ..
    } = pair(true);
    let first = alice.encrypt(b"hello bob").expect("encrypt");
    bob.decrypt(&first).expect("bob opens");
    let reply = bob.encrypt(b"hello alice").expect("reply");
    assert_eq!(reply[0], TAG_RATCHET_MESSAGE);
    assert_eq!(
        first_message_one_time_prekey_id(&reply),
        Err(CryptoError::MalformedMessage)
    );

    alice.decrypt(&reply).expect("alice opens the reply");
    let later = alice.encrypt(b"after the reply").expect("encrypt");
    assert_eq!(later[0], TAG_RATCHET_MESSAGE);
    assert_eq!(
        first_message_one_time_prekey_id(&later),
        Err(CryptoError::MalformedMessage)
    );
}

#[test]
fn malformed_input_is_refused() {
    let Pair { mut alice, .. } = pair(true);
    let first = alice.encrypt(b"hello bob").expect("encrypt");
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("tag only", vec![TAG_SESSION_STARTING_MESSAGE]),
        ("unknown tag 0", vec![0, 1, 2, 3]),
        ("unknown tag 1", vec![1, 1, 2, 3]),
        ("unknown tag 4", vec![4, 1, 2, 3]),
        ("unknown tag 255", vec![255, 1, 2, 3]),
        (
            "garbage body",
            vec![TAG_SESSION_STARTING_MESSAGE, 0, 0, 0, 0],
        ),
        ("truncated message", first[..first.len() / 2].to_vec()),
        ("without the tag", first[1..].to_vec()),
    ];
    let mut wrong_tag = first.clone();
    wrong_tag[0] = TAG_RATCHET_MESSAGE;
    cases.push(("session-starting body under the ratchet tag", wrong_tag));
    let mut trailing = first.clone();
    trailing.extend_from_slice(&[0xAA; 16]);
    cases.push(("trailing bytes after the message", trailing));

    for (name, input) in cases {
        assert_eq!(
            first_message_one_time_prekey_id(&input),
            Err(CryptoError::MalformedMessage),
            "{name}"
        );
    }
}

#[test]
fn the_size_limit_is_checked_before_parsing() {
    let mut at_limit = vec![0_u8; MAX_CIPHERTEXT_BYTES];
    at_limit[0] = TAG_SESSION_STARTING_MESSAGE;
    // At the limit the bytes are parsed (and found malformed); one byte more is
    // refused for its size, which only happens if nothing was parsed first.
    assert_eq!(
        first_message_one_time_prekey_id(&at_limit),
        Err(CryptoError::MalformedMessage)
    );
    at_limit.push(0);
    assert_eq!(
        first_message_one_time_prekey_id(&at_limit),
        Err(CryptoError::MessageTooLarge)
    );
}

#[test]
fn an_oversized_real_first_message_is_refused_for_its_size() {
    let Pair { mut alice, .. } = pair(true);
    let mut first = alice.encrypt(b"hello bob").expect("encrypt");
    first.resize(MAX_CIPHERTEXT_BYTES + 1, 0);
    assert_eq!(
        first_message_one_time_prekey_id(&first),
        Err(CryptoError::MessageTooLarge)
    );
}
