// SPDX-License-Identifier: AGPL-3.0-only
//! PS-445: the receiver reads the one-time prekey id a first message names
//! before opening it. Real libsignal sessions and real signed prekey batches;
//! the id read is compared with the id the published batch handed out.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account,
    envelope::Envelope,
    error::CoreError,
    inbox::Inbox,
    outbound::OutboundConversation,
    registration::{FIRST_VERSION, first_records, network_ids, one_time_prekey_batch},
};
use pigeon_crypto::{
    clock::Clock,
    device_auth::DeviceAuthKey,
    device_bundle::VerifiedDeviceBundle,
    error::CryptoError,
    identity_records::{
        device_list::{RemoteDevice, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    prekeys::{PrivatePrekeys, generate_prekeys_with_registration_id},
    registration_id::RegistrationId,
    session::Session,
};
use pigeon_proto::directory::OneTimePrekey;

const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"9876543210zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkji";
const MALLORY_SEED: &[u8; 64] = b"mallorymallorymallorymallorymallorymallorymallorymallorymallory0";
const NODE_PEER_ID: &[u8] = b"a node peer id";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_hours(500_000)
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

/// One device with its published records as a verifier reads them.
struct Peer {
    account: Account,
    remote: RemoteDevice,
    bundle: VerifiedDeviceBundle,
    one_time_prekey: Option<OneTimePrekey>,
    /// The ids of every one-time prekey of the signed batch the device holds.
    one_time_prekey_ids: Vec<u32>,
    private_prekeys: PrivatePrekeys,
}

/// Publishes the first records of `seed` under a fresh device key and verifies
/// them. With `with_one_time_prekey` the node also hands out one one-time
/// prekey of a signed batch.
fn peer(seed: &[u8; 64], with_one_time_prekey: bool) -> Peer {
    peer_holding(seed, usize::from(with_one_time_prekey))
}

/// Like [`peer`], with a signed batch of `batch_size` one-time prekeys held;
/// the node hands out the first one.
fn peer_holding(seed: &[u8; 64], batch_size: usize) -> Peer {
    let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
    let device_key = DeviceAuthKey::generate().unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let mut records = first_records(&account, &device_key, networks, &TestClock).unwrap();
    let batch = (batch_size > 0).then(|| {
        one_time_prekey_batch(
            &account,
            &device_key,
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            batch_size,
            &|_| false,
        )
        .unwrap()
    });
    let one_time_prekey = batch.as_ref().map(|batch| batch.one_time_prekeys[0]);
    let one_time_prekey_ids = batch.map_or_else(Vec::new, |batch| {
        batch
            .one_time_prekeys
            .iter()
            .map(|prekey| prekey.id)
            .collect()
    });
    let doc = VerifiedIdentityDoc::verify(
        &records.identity_doc,
        &account.account_id().unwrap(),
        None,
        None,
    )
    .unwrap();
    let list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
    let remote = list.active_device(account.device_id()).unwrap();
    let bundle = VerifiedDeviceBundle::verify(&records.device_bundle, doc.keys(), &remote).unwrap();
    Peer {
        account,
        remote,
        bundle,
        one_time_prekey,
        one_time_prekey_ids,
        private_prekeys: records.private_prekeys,
    }
}

fn start(sender: &Account, recipient: &Peer) -> OutboundConversation {
    OutboundConversation::start_to_device(
        sender,
        &recipient.remote,
        &recipient.bundle,
        recipient.one_time_prekey.as_ref(),
        clock(),
    )
    .unwrap()
}

#[test]
fn a_first_message_names_the_one_time_prekey_it_spends() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let handed_out = bob.one_time_prekey.unwrap().id;
    let first = start(&alice.account, &bob).seal(b"first").unwrap();

    let id = Inbox::first_message_prekey_id(&first).unwrap();

    assert_eq!(id, Some(handed_out));
}

#[test]
fn a_first_message_without_a_one_time_prekey_names_none() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let first = start(&alice.account, &bob).seal(b"first").unwrap();

    let id = Inbox::first_message_prekey_id(&first).unwrap();

    assert_eq!(id, None);
}

#[test]
fn reading_the_prekey_id_does_not_stop_the_message_from_opening() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let first = start(&alice.account, &bob).seal(b"still opens").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    Inbox::first_message_prekey_id(&first).unwrap();

    let opened = inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"still opens");
}

/// A blob that carries a ratchet message: Alice starts a session with Bob,
/// Bob opens the first message and replies, and the reply (Bob to Alice) is
/// wrapped in an envelope. Real libsignal sessions; only the envelope around
/// the ciphertext is built by hand, because `Inbox` never sends.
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

    let result = Inbox::first_message_prekey_id(&blob);

    assert_eq!(
        result.err(),
        Some(CoreError::Crypto(CryptoError::MalformedMessage))
    );
}

#[test]
fn a_blob_that_is_not_an_envelope_names_no_prekey() {
    assert!(matches!(
        Inbox::first_message_prekey_id(b"not a blob"),
        Err(CoreError::Envelope(_))
    ));
}

// Card PS-163: the account-addressed `Inbox::open` borrows the held set too.

#[test]
fn open_keeps_the_held_set_after_first_blobs_that_do_not_open() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let first = start(&alice.account, &bob).seal(b"the real one").unwrap();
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
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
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
    let bob = peer(BOB_SEED, true);
    let real = start(&alice.account, &bob).seal(b"from alice").unwrap();
    let mut forged = Envelope::decode(&start(&mallory.account, &bob).seal(b"x").unwrap()).unwrap();
    forged.sender_identity = alice.account.identity().unwrap().public_key().unwrap();
    forged.sender_device = alice.account.device_id();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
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
    let bob = peer(BOB_SEED, true);
    let first = start(&alice.account, &bob).seal(b"once").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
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
    let bob = peer(BOB_SEED, true);
    let first = start(&alice.account, &bob).seal(b"once").unwrap();
    let spent = Inbox::first_message_prekey_id(&first).unwrap().unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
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

/// Message 2 of a conversation that has had no reply yet: it still carries the
/// first-message wrapper, so it names a one-time prekey on the wire.
fn second_message_naming_the_prekey(alice: &Peer, bob: &Peer) -> (Vec<u8>, Vec<u8>) {
    let mut conversation = start(&alice.account, bob);
    let first = conversation.seal(b"first").unwrap();
    let second = conversation.seal(b"second").unwrap();
    assert_eq!(
        Inbox::first_message_prekey_id(&second).unwrap(),
        bob.one_time_prekey.map(|prekey| prekey.id),
        "message 2 carries the first-message wrapper"
    );
    (first, second)
}

/// The same bytes with the id of `second` rewritten to `new_id`.
fn rewrite_envelope_prekey_id(second: &[u8], new_id: u32) -> Vec<u8> {
    let envelope = Envelope::decode(second).unwrap();
    Envelope {
        ciphertext: with_rewritten_prekey_id(&envelope.ciphertext, new_id),
        ..envelope
    }
    .encode()
}

#[test]
fn open_from_device_reports_the_one_time_prekey_a_fresh_accept_spent() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let handed_out = bob.one_time_prekey.unwrap().id;
    let first = start(&alice.account, &bob).seal(b"first").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());

    let opened = inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"first");
    assert_eq!(opened.spent_one_time_prekey, Some(handed_out));
}

#[test]
fn open_reports_the_one_time_prekey_a_fresh_accept_spent() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let handed_out = bob.one_time_prekey.unwrap().id;
    let first = start(&alice.account, &bob).seal(b"first").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());

    let opened = inbox.open(&bob.account, &first).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"first");
    assert_eq!(opened.spent_one_time_prekey, Some(handed_out));
}

#[test]
fn open_from_device_reports_no_prekey_for_a_fresh_accept_without_one() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let first = start(&alice.account, &bob).seal(b"first").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());

    let opened = inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"first");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn open_reports_no_prekey_for_a_fresh_accept_without_one() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let first = start(&alice.account, &bob).seal(b"first").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());

    let opened = inbox.open(&bob.account, &first).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"first");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn open_from_device_reports_no_prekey_for_message_2_although_its_wrapper_names_one() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let (first, second) = second_message_naming_the_prekey(&alice, &bob);
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();

    let opened = inbox
        .open_from_device(&bob.account, &second, &alice.remote)
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"second");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn open_reports_no_prekey_for_message_2_although_its_wrapper_names_one() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let (first, second) = second_message_naming_the_prekey(&alice, &bob);
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    inbox.open(&bob.account, &first).unwrap();

    let opened = inbox.open(&bob.account, &second).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"second");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn open_from_device_reports_no_prekey_for_message_2_whose_wrapper_id_was_rewritten() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer_holding(BOB_SEED, 2);
    let (first, second) = second_message_naming_the_prekey(&alice, &bob);
    let other_held = bob.one_time_prekey_ids[1];
    let rewritten = rewrite_envelope_prekey_id(&second, other_held);
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    let held_before = inbox.held_prekeys().one_time_prekey_ids();
    inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();

    let opened = inbox
        .open_from_device(&bob.account, &rewritten, &alice.remote)
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"second");
    assert_eq!(opened.spent_one_time_prekey, None);
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
}

#[test]
fn open_reports_no_prekey_for_message_2_whose_wrapper_id_was_rewritten() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer_holding(BOB_SEED, 2);
    let (first, second) = second_message_naming_the_prekey(&alice, &bob);
    let other_held = bob.one_time_prekey_ids[1];
    let rewritten = rewrite_envelope_prekey_id(&second, other_held);
    assert_eq!(
        Inbox::first_message_prekey_id(&rewritten).unwrap(),
        Some(other_held),
        "the rewrite names a prekey the device really holds"
    );
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    inbox.open(&bob.account, &first).unwrap();

    let opened = inbox.open(&bob.account, &rewritten).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"second");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn the_debug_form_of_an_outcome_leaves_the_plaintext_out() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let first = start(&alice.account, &bob).seal(b"PS455-CANARY").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());

    let opened = inbox.open(&bob.account, &first).unwrap();

    let shown = format!("{opened:?}");
    assert!(!shown.contains("PS455-CANARY"), "{shown}");
    assert!(shown.contains("spent_one_time_prekey"), "{shown}");
}

/// A fresh first message from Alice to a Bob who holds two one-time prekeys,
/// with the wrapper id rewritten to the one Alice did not use.
fn fresh_first_message_with_rewritten_id() -> (Peer, Peer, Vec<u8>, Vec<u8>) {
    let alice = peer(ALICE_SEED, false);
    let bob = peer_holding(BOB_SEED, 2);
    let first = start(&alice.account, &bob).seal(b"first").unwrap();
    let other_held = bob.one_time_prekey_ids[1];
    let rewritten = rewrite_envelope_prekey_id(&first, other_held);
    assert_eq!(
        Inbox::first_message_prekey_id(&rewritten).unwrap(),
        Some(other_held),
        "the rewrite names a prekey the device really holds"
    );
    (alice, bob, first, rewritten)
}

#[test]
fn open_from_device_refuses_a_fresh_first_message_whose_wrapper_id_was_rewritten() {
    let (alice, bob, first, rewritten) = fresh_first_message_with_rewritten_id();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    let result = inbox.open_from_device(&bob.account, &rewritten, &alice.remote);

    assert!(matches!(result, Err(CoreError::Crypto(_))));
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    let opened = inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();
    assert_eq!(
        opened.spent_one_time_prekey,
        Some(bob.one_time_prekey_ids[0])
    );
}

#[test]
fn open_refuses_a_fresh_first_message_whose_wrapper_id_was_rewritten() {
    let (_alice, bob, first, rewritten) = fresh_first_message_with_rewritten_id();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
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
