// SPDX-License-Identifier: AGPL-3.0-only
//! PS-445: the receiver reads the one-time prekey id a first message names
//! before opening it. PS-163 and PS-455: what an open spends is what it really
//! used, never what the wire names. Real libsignal sessions and real signed
//! prekey batches; the id read is compared with the id the published batch
//! handed out. Reworked by PS-482: the device-bound path goes through the
//! framed first message and `bind`; the account-addressed `Inbox::open` is the
//! envelope-v1 path that stays until the removal slice.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_core::{
    account::Account,
    contact::ContactCard,
    envelope::{Envelope, EnvelopeError},
    error::CoreError,
    outbound::OutboundConversation,
};
use pigeon_crypto::{
    error::CryptoError,
    prekeys::generate_prekeys_with_registration_id,
    registration_id::RegistrationId,
    session::{Session, first_message_one_time_prekey_id},
};
use pigeon_proto::mailbox::MailboxId;
use support::{
    ALICE_SEED, BOB_SEED, MALLORY_SEED, Peer, Refused, TestClock, claimed_prekey_id, clock,
    open_first, peer, peer_holding,
};

/// An account-only conversation (envelope v1) from `sender` to the published
/// prekeys of `recipient`: the path `Inbox::open` serves.
fn start_account_only(sender: &Account, recipient: &Peer) -> OutboundConversation {
    let card = ContactCard::new(
        "/ip4/10.0.0.2/tcp/4001/p2p/12D3KooWExample".to_owned(),
        MailboxId::new([7; 32]),
        recipient
            .bundle
            .public_bundle(recipient.one_time_prekey.as_ref())
            .unwrap(),
    )
    .unwrap();
    OutboundConversation::start(sender, &card, clock()).unwrap()
}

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

/// A blob that carries a ratchet message: Alice starts a session with Bob,
/// Bob opens the first message and replies, and the reply (Bob to Alice) is
/// wrapped in an envelope. Real libsignal sessions on the account-only form
/// (envelope v1); only the envelope around the ciphertext is built by hand,
/// because `Inbox` never sends.
fn ratchet_blob() -> Vec<u8> {
    let alice = Account::from_seed_bytes(ALICE_SEED, RegistrationId::generate()).unwrap();
    let bob = Account::from_seed_bytes(BOB_SEED, RegistrationId::generate()).unwrap();
    let (bundle, private) = generate_prekeys_with_registration_id(
        &bob.identity().unwrap(),
        bob.device_id(),
        bob.registration_id(),
        &TestClock,
    )
    .unwrap();
    let mut alice_session = Session::initiate_with_registration_id(
        &alice.identity().unwrap(),
        alice.device_id(),
        alice.registration_id(),
        &bob.account_id().unwrap(),
        &bundle,
        clock(),
    )
    .unwrap();
    let mut bob_session = Session::accept(
        &bob.identity().unwrap(),
        &private,
        &alice.account_id().unwrap(),
        alice.device_id(),
        clock(),
    )
    .unwrap();
    let first = alice_session.encrypt(b"first").unwrap();
    bob_session.decrypt(&first).unwrap();
    let reply = bob_session.encrypt(b"reply").unwrap();
    Envelope {
        sender_identity: bob.identity().unwrap().public_key().unwrap(),
        sender_device: bob.device_id(),
        ciphertext: reply,
    }
    .encode()
}

#[test]
fn a_message_after_the_first_names_no_prekey_and_is_refused() {
    let blob = ratchet_blob();

    let ciphertext = Envelope::decode(&blob).unwrap().ciphertext;

    let result = first_message_one_time_prekey_id(&ciphertext);

    assert_eq!(result.err(), Some(CryptoError::MalformedMessage));
}

#[test]
fn envelope_decode_refuses_a_truncated_blob() {
    assert!(matches!(
        Envelope::decode(b"not a blob"),
        Err(EnvelopeError::Truncated)
    ));
}

// Card PS-163: the account-addressed `Inbox::open` borrows the held set too.

#[test]
fn open_keeps_the_held_set_after_first_blobs_that_do_not_open() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let first = start_account_only(&alice.account, &bob)
        .seal(b"the real one")
        .unwrap();
    let envelope = Envelope::decode(&first).unwrap();
    let last = envelope.ciphertext.len() - 1;
    let broken = |ciphertext: Vec<u8>| {
        Envelope {
            ciphertext,
            ..envelope.clone()
        }
        .encode()
    };
    let mut flipped = envelope.ciphertext.clone();
    flipped[last / 2] ^= 0x01;
    let mut mac_flipped = envelope.ciphertext.clone();
    mac_flipped[last] ^= 0x01;
    let attempts = [
        broken(vec![3_u8; last]),
        broken(envelope.ciphertext[..last / 2].to_vec()),
        broken(flipped),
        broken(mac_flipped),
    ];
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    for attempt in &attempts {
        assert!(inbox.open(&bob.account, attempt).is_err());
        assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    }

    let opened = inbox.open(&bob.account, &first).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"the real one");
}

#[test]
fn open_keeps_the_held_set_after_a_forged_first_message_in_the_name_of_a_contact() {
    let alice = peer(ALICE_SEED, false);
    let mallory = peer(MALLORY_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let real = start_account_only(&alice.account, &bob)
        .seal(b"from alice")
        .unwrap();
    let mut forged = Envelope::decode(
        &start_account_only(&mallory.account, &bob)
            .seal(b"x")
            .unwrap(),
    )
    .unwrap();
    forged.sender_identity = alice.account.identity().unwrap().public_key().unwrap();
    forged.sender_device = alice.account.device_id();
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    let result = inbox.open(&bob.account, &forged.encode());

    assert_eq!(
        result.err(),
        Some(CoreError::Crypto(CryptoError::UntrustedIdentity))
    );
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    let opened = inbox.open(&bob.account, &real).unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"from alice");
}

#[test]
fn open_refuses_a_replayed_first_message_with_a_typed_error_and_no_second_plaintext() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let first = start_account_only(&alice.account, &bob)
        .seal(b"once")
        .unwrap();
    let mut inbox = bob.inbox();
    inbox.open(&bob.account, &first).unwrap();

    let replay = inbox.open(&bob.account, &first);

    assert_eq!(
        replay.err(),
        Some(CoreError::Crypto(CryptoError::DuplicateMessage))
    );
}

#[test]
fn open_refuses_a_first_message_whose_one_time_prekey_was_spent_earlier() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let first = start_account_only(&alice.account, &bob)
        .seal(b"once")
        .unwrap();
    let spent = claimed_prekey_id(&first).unwrap();
    let mut inbox = bob.inbox();
    assert!(inbox.remove_spent_one_time_prekey(spent));

    let result = inbox.open(&bob.account, &first);

    assert!(matches!(result, Err(CoreError::Crypto(_))));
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
fn open_reports_the_one_time_prekey_a_fresh_accept_spent() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let handed_out = bob.one_time_prekey.unwrap().id;
    let first = start_account_only(&alice.account, &bob)
        .seal(b"first")
        .unwrap();
    let mut inbox = bob.inbox();

    let opened = inbox.open(&bob.account, &first).unwrap();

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
fn open_reports_no_prekey_for_a_fresh_accept_without_one() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = start_account_only(&alice.account, &bob)
        .seal(b"first")
        .unwrap();
    let mut inbox = bob.inbox();

    let opened = inbox.open(&bob.account, &first).unwrap();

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
fn open_reports_no_prekey_for_message_2_although_its_wrapper_names_one() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, true);
    let mut conversation = start_account_only(&alice.account, &bob);
    let first = conversation.seal(b"first").unwrap();
    let second = conversation.seal(b"second").unwrap();
    assert_eq!(
        claimed_prekey_id(&second),
        bob.one_time_prekey.map(|prekey| prekey.id),
        "message 2 carries the first-message wrapper"
    );
    let mut inbox = bob.inbox();
    inbox.open(&bob.account, &first).unwrap();

    let opened = inbox.open(&bob.account, &second).unwrap();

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
fn open_reports_no_prekey_for_message_2_whose_wrapper_id_was_rewritten() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer_holding(BOB_SEED, 2);
    let mut conversation = start_account_only(&alice.account, &bob);
    let first = conversation.seal(b"first").unwrap();
    let second = conversation.seal(b"second").unwrap();
    let other_held = bob.one_time_prekey_ids[1];
    let rewritten = rewrite_envelope_prekey_id(&second, other_held);
    assert_eq!(
        claimed_prekey_id(&rewritten),
        Some(other_held),
        "the rewrite names a prekey the device really holds"
    );
    let mut inbox = bob.inbox();
    inbox.open(&bob.account, &first).unwrap();

    let opened = inbox.open(&bob.account, &rewritten).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"second");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn the_debug_form_of_an_outcome_leaves_the_plaintext_out() {
    let alice = peer(ALICE_SEED, false);
    let mut bob = peer(BOB_SEED, false);
    let first = start_account_only(&alice.account, &bob)
        .seal(b"PS455-CANARY")
        .unwrap();
    let mut inbox = bob.inbox();

    let opened = inbox.open(&bob.account, &first).unwrap();

    let shown = format!("{opened:?}");
    assert!(!shown.contains("PS455-CANARY"), "{shown}");
    assert!(shown.contains("spent_one_time_prekey"), "{shown}");
}

/// A fresh first message from Alice to a Bob who holds two one-time prekeys,
/// with the wrapper id rewritten to the one Alice did not use.
fn fresh_first_message_with_rewritten_id(account_only: bool) -> (Peer, Peer, Vec<u8>, Vec<u8>) {
    let alice = peer(ALICE_SEED, false);
    let bob = peer_holding(BOB_SEED, 2);
    let first = if account_only {
        start_account_only(&alice.account, &bob)
            .seal(b"first")
            .unwrap()
    } else {
        alice.first_message_to(&bob, b"first")
    };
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
    let (alice, mut bob, first, rewritten) = fresh_first_message_with_rewritten_id(false);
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

#[test]
fn open_refuses_a_fresh_first_message_whose_wrapper_id_was_rewritten() {
    let (_alice, mut bob, first, rewritten) = fresh_first_message_with_rewritten_id(true);
    let mut inbox = bob.inbox();
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    let result = inbox.open(&bob.account, &rewritten);

    assert!(matches!(result, Err(CoreError::Crypto(_))));
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    let opened = inbox.open(&bob.account, &first).unwrap();
    assert_eq!(
        opened.spent_one_time_prekey,
        Some(bob.one_time_prekey_ids[0])
    );
}
