// SPDX-License-Identifier: AGPL-3.0-only
//! PS-016: two accounts exchange messages through the domain layer with real
//! libsignal sessions; the "mailbox" is a plain vector of blobs.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account,
    contact::ContactCard,
    envelope::ENVELOPE_HEADER_BYTES,
    envelope::Envelope,
    error::CoreError,
    inbox::Inbox,
    outbound::OutboundConversation,
    padding::{BUCKET_BYTES, MAX_RATCHET_PAYLOAD_BYTES},
};
use pigeon_crypto::{
    clock::Clock, registration_id::RegistrationId, session::first_message_one_time_prekey_id,
};
use pigeon_proto::mailbox::MailboxId;

const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"9876543210zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkji";
const MALLORY_SEED: &[u8; 64] = b"mallorymallorymallorymallorymallorymallorymallorymallorymallory0";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

/// The one-time prekey id a blob claims on the wire, read before any open.
/// The id is not authenticated (PS-433 R1): tests use it to name the prekey a
/// first message was built for, never as proof of what an open spent.
fn claimed_prekey_id(blob: &[u8]) -> Option<u32> {
    first_message_one_time_prekey_id(&Envelope::decode(blob).unwrap().ciphertext).unwrap()
}

struct Recipient {
    account: Account,
    inbox: Inbox,
    card: ContactCard,
}

fn recipient(seed: &[u8; 64]) -> Recipient {
    let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
    let (inbox, bundle) = Inbox::publish(&account, clock()).unwrap();
    let card = ContactCard::new(
        "/ip4/10.0.0.2/tcp/4001/p2p/12D3KooWExample".to_owned(),
        MailboxId::new([7; 32]),
        bundle,
    )
    .unwrap();
    Recipient {
        account,
        inbox,
        card,
    }
}

#[test]
fn a_message_is_sealed_padded_and_opened_by_the_recipient() {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let mut bob = recipient(BOB_SEED);
    let mut conversation = OutboundConversation::start(&alice, &bob.card, clock()).unwrap();

    let sealed = conversation.seal(b"PS016-CANARY-hello bob").unwrap();

    assert!(
        sealed.len() <= BUCKET_BYTES[0],
        "a session-starting blob of the first bucket fits it: {}",
        sealed.len()
    );
    assert!(
        !sealed.windows(10).any(|window| window == b"PS016-CANA"),
        "the plaintext is not in the blob"
    );
    let opened = bob.inbox.open(&bob.account, &sealed).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"PS016-CANARY-hello bob");
}

#[test]
fn later_messages_use_the_session_the_first_one_started() {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let mut bob = recipient(BOB_SEED);
    let mut conversation = OutboundConversation::start(&alice, &bob.card, clock()).unwrap();

    let first = conversation.seal(b"one").unwrap();
    let second = conversation.seal(b"two").unwrap();

    assert_eq!(
        bob.inbox
            .open(&bob.account, &first)
            .unwrap()
            .plaintext
            .as_slice(),
        b"one"
    );
    assert_eq!(
        bob.inbox
            .open(&bob.account, &second)
            .unwrap()
            .plaintext
            .as_slice(),
        b"two"
    );
}

#[test]
fn a_replayed_blob_is_refused() {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let mut bob = recipient(BOB_SEED);
    let mut conversation = OutboundConversation::start(&alice, &bob.card, clock()).unwrap();
    let first = conversation.seal(b"one").unwrap();
    let second = conversation.seal(b"two").unwrap();
    bob.inbox.open(&bob.account, &first).unwrap();
    bob.inbox.open(&bob.account, &second).unwrap();

    let replay = bob.inbox.open(&bob.account, &second);

    assert!(replay.is_err(), "a replay must not decrypt again");
}

#[test]
fn the_largest_plaintext_still_fits_the_largest_blob() {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let mut bob = recipient(BOB_SEED);
    let mut conversation = OutboundConversation::start(&alice, &bob.card, clock()).unwrap();
    let plaintext = vec![0x5A_u8; MAX_RATCHET_PAYLOAD_BYTES];

    let sealed = conversation.seal(&plaintext).unwrap();

    assert!(
        sealed.len() <= *BUCKET_BYTES.last().unwrap(),
        "{}",
        sealed.len()
    );
    assert!(
        sealed.len() > BUCKET_BYTES[2],
        "it is in the largest bucket"
    );
    assert_eq!(
        bob.inbox
            .open(&bob.account, &sealed)
            .unwrap()
            .plaintext
            .as_slice(),
        plaintext
    );
}

#[test]
fn a_plaintext_past_the_limit_is_refused() {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let bob = recipient(BOB_SEED);
    let mut conversation = OutboundConversation::start(&alice, &bob.card, clock()).unwrap();

    let result = conversation.seal(&vec![0_u8; MAX_RATCHET_PAYLOAD_BYTES + 1]);

    assert!(matches!(result, Err(CoreError::Padding(_))));
}

#[test]
fn a_blob_whose_envelope_claims_another_sender_does_not_decrypt() {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let mallory = Account::from_seed_bytes(MALLORY_SEED, RegistrationId::generate()).unwrap();
    let mut bob = recipient(BOB_SEED);
    let mut conversation = OutboundConversation::start(&alice, &bob.card, clock()).unwrap();
    let sealed = conversation.seal(b"from alice").unwrap();
    // Mallory rewrites the header so the message looks like hers.
    let mut envelope = Envelope::decode(&sealed).unwrap();
    envelope.sender_identity = mallory.identity().unwrap().public_key().unwrap();
    let forged = envelope.encode();

    let result = bob.inbox.open(&bob.account, &forged);

    assert!(
        result.is_err(),
        "the claimed sender must match the ciphertext"
    );
}

/// Alice's and Mallory's first messages to the same published bundle, both
/// naming the one-time prekey it carries, and the id they name.
fn two_first_messages_naming_one_prekey(bob: &Recipient) -> (Vec<u8>, Vec<u8>, u32) {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let mallory = Account::from_seed_bytes(MALLORY_SEED, RegistrationId::generate()).unwrap();
    let first = OutboundConversation::start(&alice, &bob.card, clock())
        .unwrap()
        .seal(b"alice")
        .unwrap();
    let second = OutboundConversation::start(&mallory, &bob.card, clock())
        .unwrap()
        .seal(b"mallory")
        .unwrap();
    let spent = claimed_prekey_id(&first).unwrap();
    (first, second, spent)
}

#[test]
fn a_second_new_sender_is_refused_once_the_caller_removed_the_spent_one_time_prekey() {
    let mut bob = recipient(BOB_SEED);
    let (first, second, spent) = two_first_messages_naming_one_prekey(&bob);
    bob.inbox.open(&bob.account, &first).unwrap();
    assert!(bob.inbox.remove_spent_one_time_prekey(spent));

    let result = bob.inbox.open(&bob.account, &second);

    assert!(
        matches!(result, Err(CoreError::Crypto(_))),
        "a typed crypto error and no plaintext: {result:?}"
    );
}

/// Pins the interim behaviour (PS-163, until PS-433 lands): the inbox does not
/// track spent one-time prekeys; the caller removes the spent one after a fresh
/// open. Until it does, a second sender naming the same id opens. If the inbox
/// ever tracks spent ids itself, this test flips to a refusal.
#[test]
fn a_second_new_sender_opens_while_the_caller_has_not_removed_the_spent_prekey() {
    let mut bob = recipient(BOB_SEED);
    let (first, second, _) = two_first_messages_naming_one_prekey(&bob);
    bob.inbox.open(&bob.account, &first).unwrap();

    let opened = bob.inbox.open(&bob.account, &second).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"mallory");
}

#[test]
fn a_blob_that_is_not_an_envelope_is_refused() {
    let mut bob = recipient(BOB_SEED);

    let result = bob.inbox.open(&bob.account, b"not a blob");

    assert!(matches!(result, Err(CoreError::Envelope(_))));
}

/// The first message of a new conversation with `bob`, sealed for `plaintext`.
fn first_blob(seed: &[u8; 64], bob: &Recipient, plaintext: &[u8]) -> Vec<u8> {
    let sender = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
    OutboundConversation::start(&sender, &bob.card, clock())
        .unwrap()
        .seal(plaintext)
        .unwrap()
}

/// PS-320: every new session draws its own random registration id, which
/// libsignal writes as a varint, so a session-starting blob is 1 byte longer
/// when the id is 128 or more (for example 2830 instead of 2829 bytes in the
/// first bucket). 127 of the 16380 possible ids are below 128, so about 0.8% of
/// sessions are the shorter one. The byte comes from the session, not from the
/// message: two messages of one session never differ. The padding property is
/// therefore checked inside one session, where the blobs differ only in the
/// plaintext length.
#[test]
fn first_messages_of_different_lengths_in_one_bucket_have_the_same_stored_length() {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let bob = recipient(BOB_SEED);
    let mut conversation = OutboundConversation::start(&alice, &bob.card, clock()).unwrap();

    // Bob has not answered, so both blobs still start the session.
    let short = conversation.seal(b"hi").unwrap();
    let long = conversation.seal(&[b'x'; 900]).unwrap();

    assert_eq!(
        short.len(),
        long.len(),
        "the node must not learn the length"
    );
    assert_eq!(
        short[..ENVELOPE_HEADER_BYTES],
        long[..ENVELOPE_HEADER_BYTES],
        "the visible header is the same too"
    );
}

#[test]
fn later_messages_of_different_lengths_in_one_bucket_have_the_same_stored_length() {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let mut bob = recipient(BOB_SEED);
    let mut conversation = OutboundConversation::start(&alice, &bob.card, clock()).unwrap();
    let first = conversation.seal(b"one").unwrap();
    bob.inbox.open(&bob.account, &first).unwrap();

    let short = conversation.seal(b"hi").unwrap();
    let long = conversation.seal(&[b'y'; 900]).unwrap();

    assert_eq!(short.len(), long.len());
}

#[test]
fn the_stored_length_follows_the_bucket_not_the_message() {
    let bob = recipient(BOB_SEED);
    let small = first_blob(ALICE_SEED, &bob, &[b'a'; 10]);
    let large = first_blob(ALICE_SEED, &bob, &[b'a'; 5000]);

    assert!(
        large.len() > small.len() + 10_000,
        "another bucket is visible"
    );
}
