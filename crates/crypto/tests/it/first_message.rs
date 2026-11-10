// SPDX-License-Identifier: AGPL-3.0-only
//! Card PS-444: the one-time prekey id a first message names is read from the
//! ciphertext, without decrypting. Card PS-482: so is whether a message starts
//! a session, which is how a receiver routes it. Real PQXDH sessions through
//! the public API, real libsignal parsing, no mocks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::error::CryptoError;
use pigeon_crypto::session::{
    MAX_CIPHERTEXT_BYTES, Session, first_message_one_time_prekey_id, starts_session,
};
use support::{Peer, Published, SEED_V1, SEED_V2};

/// Framing tags of `framing.rs`.
const TAG_RATCHET_MESSAGE: u8 = 2;
const TAG_SESSION_STARTING_MESSAGE: u8 = 3;

/// Alice's session to Bob, Bob's side ready to accept, and Bob's private
/// prekeys as published (a copy for the id lookups is the caller's job).
struct Pair {
    alice_peer: Peer,
    bob_peer: Peer,
    published: Published,
    alice: Session,
    bob_held_ids: Vec<u32>,
}

impl Pair {
    /// A session-starting message from Alice: the only way to send one.
    fn first(&mut self, payload: &[u8]) -> Vec<u8> {
        self.alice_peer.seal_first(&mut self.alice, payload)
    }
}

fn pair(with_one_time_prekey: bool) -> Pair {
    let alice_peer = Peer::of(SEED_V1, 1);
    let bob_peer = Peer::of(SEED_V2, 2);
    let published = bob_peer.publish(with_one_time_prekey);
    let bob_held_ids = published.private.one_time_prekey_ids();
    let alice = alice_peer
        .initiate_to(&bob_peer, &published)
        .expect("initiate");
    Pair {
        alice_peer,
        bob_peer,
        published,
        alice,
        bob_held_ids,
    }
}

#[test]
fn a_first_message_names_the_one_time_prekey_of_the_bundle_it_answers() {
    let mut pair = pair(true);
    let bob_held_ids = pair.bob_held_ids.clone();
    assert_eq!(bob_held_ids.len(), 1);
    let first = pair.first(b"hello bob");
    assert_eq!(first[0], TAG_SESSION_STARTING_MESSAGE);
    assert_eq!(
        first_message_one_time_prekey_id(&first),
        Ok(Some(bob_held_ids[0]))
    );
}

#[test]
fn a_first_message_to_a_bundle_without_a_one_time_prekey_names_none() {
    let mut pair = pair(false);
    assert_eq!(pair.bob_held_ids, Vec::<u32>::new());
    let first = pair.first(b"hello bob");
    assert_eq!(first[0], TAG_SESSION_STARTING_MESSAGE);
    assert_eq!(first_message_one_time_prekey_id(&first), Ok(None));
}

#[test]
fn every_session_starting_message_before_the_first_reply_names_the_same_id() {
    let mut pair = pair(true);
    for round in 0..3 {
        let message = pair.first(&[round; 8]);
        assert_eq!(message[0], TAG_SESSION_STARTING_MESSAGE);
        assert_eq!(
            first_message_one_time_prekey_id(&message),
            Ok(Some(pair.bob_held_ids[0])),
            "message {round}"
        );
    }
}

#[test]
fn reading_the_id_decrypts_nothing_and_leaves_the_message_openable() {
    let mut pair = pair(true);
    let first = pair.first(b"hello bob");
    let before = first_message_one_time_prekey_id(&first);
    assert_eq!(first_message_one_time_prekey_id(&first), before);
    let bound = pair
        .bob_peer
        .open_first(
            &pair.alice_peer,
            &pair.published.private,
            &Vec::new(),
            &first,
        )
        .expect("bob opens the first message");
    assert_eq!(support::payload_of(&bound), b"hello bob");
}

#[test]
fn a_ratchet_message_names_no_prekey_and_is_refused() {
    let mut pair = pair(true);
    let first = pair.first(b"hello bob");
    let mut bob = pair
        .bob_peer
        .open_first(
            &pair.alice_peer,
            &pair.published.private,
            &Vec::new(),
            &first,
        )
        .expect("bob opens")
        .session;
    let mut alice = pair.alice;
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
    let mut pair = pair(true);
    let first = pair.first(b"hello bob");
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
    let mut pair = pair(true);
    let mut first = pair.first(b"hello bob");
    first.resize(MAX_CIPHERTEXT_BYTES + 1, 0);
    assert_eq!(
        first_message_one_time_prekey_id(&first),
        Err(CryptoError::MessageTooLarge)
    );
}

#[test]
fn a_session_starting_message_is_told_from_a_ratchet_message_without_decrypting() {
    let mut pair = pair(true);
    let first = pair.first(b"hello bob");
    assert_eq!(starts_session(&first), Ok(true));

    let mut bob = pair
        .bob_peer
        .open_first(
            &pair.alice_peer,
            &pair.published.private,
            &Vec::new(),
            &first,
        )
        .expect("bob opens")
        .session;
    let reply = bob.encrypt(b"hello alice").expect("reply");
    assert_eq!(starts_session(&reply), Ok(false));
}

#[test]
fn starts_session_refuses_what_does_not_parse_and_what_is_too_large() {
    assert_eq!(starts_session(&[]), Err(CryptoError::MalformedMessage));
    assert_eq!(
        starts_session(&[TAG_SESSION_STARTING_MESSAGE, 0, 0]),
        Err(CryptoError::MalformedMessage)
    );
    assert_eq!(
        starts_session(&vec![0_u8; MAX_CIPHERTEXT_BYTES + 1]),
        Err(CryptoError::MessageTooLarge)
    );
}
