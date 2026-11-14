// SPDX-License-Identifier: AGPL-3.0-only
//! PS-445: the receiver reads the one-time prekey id a first message names
//! before opening it. PS-163 and PS-455: what an open spends is what it really
//! used, never what the wire names. Real libsignal sessions and real signed
//! prekey batches; the id read is compared with the id the published batch
//! handed out. Reworked by PS-482: the device-bound path goes through the
//! framed first message and `bind`; the account-addressed `Inbox::open` of the
//! envelope-v1 path went with PS-438, and so did its twins in this file.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_core::{
    envelope::{Envelope, EnvelopeError},
    error::CoreError,
};
use support::{
    ALICE_SEED, BOB_SEED, Peer, Refused, claimed_prekey_id, open_first, peer, peer_holding,
};

#[test]
fn a_first_message_names_the_one_time_prekey_it_spends() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let handed_out = bob.one_time_prekey.unwrap().id;
    let first = alice.first_message_to(&bob, b"first");

    let id = claimed_prekey_id(&first);

    assert_eq!(id, Some(handed_out));
}

#[test]
fn a_first_message_without_a_one_time_prekey_names_none() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"first");

    let id = claimed_prekey_id(&first);

    assert_eq!(id, None);
}

#[test]
fn envelope_decode_refuses_a_truncated_blob() {
    assert!(matches!(
        Envelope::decode(b"not a blob"),
        Err(EnvelopeError::Truncated)
    ));
}

// Card PS-455: the outcome says what the open really did.

/// Re-encodes the one-time prekey id of the first-message wrapper in a framed
/// ciphertext (`tag 3 | version byte | protobuf`, field 1 is the id), the way
/// anyone who can write to the mailbox can: the id is not authenticated.
fn with_rewritten_prekey_id(ciphertext: &[u8], new_id: u32) -> Vec<u8> {
    const TAG_PREKEY_MESSAGE: u8 = 3;
    const PREKEY_ID_FIELD_KEY: u8 = 0x08;
    const VARINT_MORE: u8 = 0x80;
    assert_eq!(ciphertext[0], TAG_PREKEY_MESSAGE);
    assert_eq!(ciphertext[2], PREKEY_ID_FIELD_KEY);
    let old_varint_len = ciphertext[3..]
        .iter()
        .position(|byte| byte & VARINT_MORE == 0)
        .unwrap()
        + 1;
    let mut varint = Vec::new();
    let mut rest = new_id;
    loop {
        let low = (rest & 0x7F) as u8;
        rest >>= 7;
        if rest == 0 {
            varint.push(low);
            break;
        }
        varint.push(low | VARINT_MORE);
    }
    let mut rewritten = ciphertext[..3].to_vec();
    rewritten.extend_from_slice(&varint);
    rewritten.extend_from_slice(&ciphertext[3 + old_varint_len..]);
    rewritten
}

/// The same bytes with the id of `blob` rewritten to `new_id`.
fn rewrite_envelope_prekey_id(blob: &[u8], new_id: u32) -> Vec<u8> {
    let envelope = Envelope::decode(blob).unwrap();
    Envelope {
        ciphertext: with_rewritten_prekey_id(&envelope.ciphertext, new_id),
        ..envelope
    }
    .encode()
}

/// Message 1 and message 2 of a device-bound conversation that has had no
/// reply yet: both are session-starting, so message 2 still names the
/// one-time prekey on the wire.
fn two_messages_naming_the_prekey(alice: &Peer, bob: &Peer) -> (Vec<u8>, Vec<u8>) {
    let mut conversation = support::start(&alice.account, bob);
    let first = alice.seal(&mut conversation, b"first");
    let second = alice.seal(&mut conversation, b"second");
    assert_eq!(
        claimed_prekey_id(&second),
        bob.one_time_prekey.map(|prekey| prekey.id),
        "message 2 carries the first-message wrapper"
    );
    (first, second)
}

#[test]
fn the_first_message_reports_the_one_time_prekey_a_fresh_accept_spent() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let handed_out = bob.one_time_prekey.unwrap().id;
    let first = alice.first_message_to(&bob, b"first");
    let mut inbox = bob.inbox();

    let opened = open_first(&bob, &mut inbox, &first, None).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"first");
    assert_eq!(opened.spent_one_time_prekey, Some(handed_out));
}

#[test]
fn the_first_message_reports_no_prekey_for_a_fresh_accept_without_one() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"first");
    let mut inbox = bob.inbox();

    let opened = open_first(&bob, &mut inbox, &first, None).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"first");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn message_2_reports_no_prekey_although_its_wrapper_names_one() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let (first, second) = two_messages_naming_the_prekey(&alice, &bob);
    let mut inbox = bob.inbox();
    open_first(&bob, &mut inbox, &first, None).unwrap();

    // Message 2 is session-starting, so it binds again (V5), as a message of a
    // held contact: it continues the state message 1 made and spends nothing.
    let opened = open_first(&bob, &mut inbox, &second, Some(&alice.remote)).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"second");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn message_2_reports_no_prekey_when_its_wrapper_id_was_rewritten_to_a_held_one() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer_holding(BOB_SEED, 2);
    let (first, second) = two_messages_naming_the_prekey(&alice, &bob);
    let other_held = bob.one_time_prekey_ids[1];
    let rewritten = rewrite_envelope_prekey_id(&second, other_held);
    assert_eq!(
        claimed_prekey_id(&rewritten),
        Some(other_held),
        "the rewrite names a prekey the device really holds"
    );
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();
    open_first(&bob, &mut inbox, &first, None).unwrap();

    let opened = open_first(&bob, &mut inbox, &rewritten, Some(&alice.remote)).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"second");
    assert_eq!(opened.spent_one_time_prekey, None);
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
}

#[test]
fn message_2_reports_no_prekey_when_its_wrapper_id_names_one_the_device_never_held() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer_holding(BOB_SEED, 1);
    let (first, second) = two_messages_naming_the_prekey(&alice, &bob);
    let rewritten = rewrite_envelope_prekey_id(&second, 0x00FF_FFF0);
    let mut inbox = bob.inbox();
    open_first(&bob, &mut inbox, &first, None).unwrap();

    let opened = open_first(&bob, &mut inbox, &rewritten, Some(&alice.remote)).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"second");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn the_debug_form_of_an_outcome_leaves_the_plaintext_out() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = alice.first_message_to(&bob, b"PS455-CANARY");
    let mut inbox = bob.inbox();

    let opened = open_first(&bob, &mut inbox, &first, None).unwrap();

    let shown = format!("{opened:?}");
    assert!(!shown.contains("PS455-CANARY"), "{shown}");
    assert!(shown.contains("spent_one_time_prekey"), "{shown}");
}

/// A fresh first message from Alice to a Bob who holds two one-time prekeys,
/// with the wrapper id rewritten to the one Alice did not use.
fn fresh_first_message_with_rewritten_id() -> (Peer, Peer, Vec<u8>, Vec<u8>) {
    let alice = peer(ALICE_SEED, false);
    let bob = peer_holding(BOB_SEED, 2);
    let first = alice.first_message_to(&bob, b"first");
    let other_held = bob.one_time_prekey_ids[1];
    let rewritten = rewrite_envelope_prekey_id(&first, other_held);
    assert_eq!(
        claimed_prekey_id(&rewritten),
        Some(other_held),
        "the rewrite names a prekey the device really holds"
    );
    (alice, bob, first, rewritten)
}

#[test]
fn the_first_message_path_refuses_a_fresh_first_message_whose_wrapper_id_was_rewritten() {
    let (alice, mut bob, first, rewritten) = fresh_first_message_with_rewritten_id();
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    let result = open_first(&bob, &mut inbox, &rewritten, Some(&alice.remote));

    assert!(matches!(result, Err(Refused::Core(CoreError::Crypto(_)))));
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    let opened = open_first(&bob, &mut inbox, &first, Some(&alice.remote)).unwrap();
    assert_eq!(
        opened.spent_one_time_prekey,
        Some(bob.one_time_prekey_ids[0])
    );
}
