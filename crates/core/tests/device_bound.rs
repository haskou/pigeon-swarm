// SPDX-License-Identifier: AGPL-3.0-only
//! PS-305: two accounts exchange messages through device-bound sessions. The
//! recipient is a `RemoteDevice` of a verified `DeviceList` and a
//! `VerifiedDeviceBundle`, the way a client reads them from the directory, and
//! the receiver opens with the sender's verified device and the private
//! prekeys of the published bundle. Real libsignal sessions, real signatures.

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
    device::DeviceId,
    device_auth::DeviceAuthKey,
    device_bundle::VerifiedDeviceBundle,
    error::CryptoError,
    identity_records::{
        RecordSigner,
        device_list::{DeviceSet, RemoteDevice, VerifiedDeviceList},
        identity_doc::VerifiedIdentityDoc,
    },
    prekeys::PrivatePrekeys,
    registration_id::RegistrationId,
    session::{Session, first_message_one_time_prekey_id},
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

/// The one-time prekey id a blob claims on the wire, read before any open.
/// The id is not authenticated (PS-433 R1): tests use it to name the prekey a
/// first message was built for, never as proof of what an open spent.
fn claimed_prekey_id(blob: &[u8]) -> Option<u32> {
    first_message_one_time_prekey_id(&Envelope::decode(blob).unwrap().ciphertext).unwrap()
}

/// One device with its published records as a verifier reads them.
struct Peer {
    account: Account,
    remote: RemoteDevice,
    bundle: VerifiedDeviceBundle,
    one_time_prekey: Option<OneTimePrekey>,
    private_prekeys: PrivatePrekeys,
}

/// Publishes the first records of `seed` under a fresh device key and verifies
/// them. With `with_one_time_prekey` the node also hands out one one-time
/// prekey of a signed batch.
fn peer(seed: &[u8; 64], with_one_time_prekey: bool) -> Peer {
    let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
    let device_key = DeviceAuthKey::generate().unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let mut records = first_records(&account, &device_key, networks, &TestClock).unwrap();
    let one_time_prekey = with_one_time_prekey.then(|| {
        let batch = one_time_prekey_batch(
            &account,
            &device_key,
            &mut records.private_prekeys,
            NODE_PEER_ID,
            FIRST_VERSION,
            1,
            &|_| false,
        )
        .unwrap();
        batch.one_time_prekeys[0]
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
        private_prekeys: records.private_prekeys,
    }
}

/// The second device of the account behind `owner`, as a verifier reads it
/// from a newer `DeviceList` that lists the first device and a new device with
/// id 2 under a key of its own.
fn second_device_of(owner: &Peer) -> RemoteDevice {
    let identity = owner.account.identity().unwrap();
    let identity_pq = owner.account.identity_pq().unwrap();
    let signer = RecordSigner::new(&identity, &identity_pq).unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let doc_bytes = signer.identity_doc(FIRST_VERSION, networks).unwrap();
    let doc =
        VerifiedIdentityDoc::verify(&doc_bytes, &owner.account.account_id().unwrap(), None, None)
            .unwrap();
    let second_id = DeviceId::new(2).unwrap();
    let mut devices = DeviceSet::new();
    devices
        .add(owner.remote.device_id(), *owner.remote.key())
        .unwrap();
    let second_key = DeviceAuthKey::generate().unwrap();
    devices
        .add(second_id, second_key.public_key().unwrap())
        .unwrap();
    let list_bytes = signer.device_list(FIRST_VERSION + 1, &devices).unwrap();
    let list = VerifiedDeviceList::verify(&list_bytes, doc.keys(), None).unwrap();
    list.active_device(second_id).unwrap()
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

fn roundtrip(with_one_time_prekey: bool) {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, with_one_time_prekey);
    let mut conversation = start(&alice.account, &bob);
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());

    let first = conversation.seal(b"PS305-first").unwrap();
    let claimed = Inbox::peek_sender(&first).unwrap();
    assert_eq!(claimed.account_id, *alice.remote.account_id());
    assert_eq!(claimed.device_id, alice.remote.device_id());
    let opened = inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"PS305-first");

    let second = conversation.seal(b"PS305-second").unwrap();
    let opened = inbox
        .open_from_device(&bob.account, &second, &alice.remote)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"PS305-second");
}

#[test]
fn a_device_bound_message_is_opened_with_a_one_time_prekey() {
    roundtrip(true);
}

#[test]
fn a_device_bound_message_is_opened_without_a_one_time_prekey() {
    roundtrip(false);
}

#[test]
fn a_bundle_verified_for_another_device_is_refused() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let mallory = peer(MALLORY_SEED, false);

    let result = OutboundConversation::start_to_device(
        &alice.account,
        &bob.remote,
        &mallory.bundle,
        None,
        clock(),
    );

    assert_eq!(
        result.err(),
        Some(CoreError::Crypto(CryptoError::InvalidBundle))
    );
}

#[test]
fn a_blob_from_another_device_than_the_verified_one_is_refused_and_spends_no_prekeys() {
    let alice = peer(ALICE_SEED, false);
    let mallory = peer(MALLORY_SEED, false);
    let bob = peer(BOB_SEED, false);
    let mut conversation = start(&alice.account, &bob);
    let first = conversation.seal(b"from alice").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());

    let result = inbox.open_from_device(&bob.account, &first, &mallory.remote);

    assert_eq!(result.err(), Some(CoreError::SenderMismatch));
    let opened = inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"from alice");
}

#[test]
fn a_new_holder_of_a_device_id_starts_a_session_beside_the_old_one_and_never_reaches_it() {
    let old_alice = peer(ALICE_SEED, false);
    // Same account and device id, another device key: the id was reused.
    let new_alice = peer(ALICE_SEED, false);
    assert_eq!(old_alice.remote.device_id(), new_alice.remote.device_id());
    assert_ne!(old_alice.remote.key(), new_alice.remote.key());
    let bob = peer(BOB_SEED, false);
    let mut old_conversation = start(&old_alice.account, &bob);
    let first = old_conversation.seal(b"old").unwrap();
    let later = old_conversation.seal(b"old again").unwrap();
    let from_new = start(&new_alice.account, &bob).seal(b"new").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    inbox
        .open_from_device(&bob.account, &first, &old_alice.remote)
        .unwrap();

    let opened_new = inbox
        .open_from_device(&bob.account, &from_new, &new_alice.remote)
        .unwrap();
    let opened_later = inbox
        .open_from_device(&bob.account, &later, &old_alice.remote)
        .unwrap();

    assert_eq!(opened_new.plaintext.as_slice(), b"new");
    assert_eq!(opened_later.plaintext.as_slice(), b"old again");
}

/// Pins the current behaviour, not a wished-for one. The envelope names the
/// sender account and device id but never the device key (ADR 0011 section 2.6,
/// decision S2: the key only labels the receiver's session slot), so a first
/// blob sealed under the old key opens with the `RemoteDevice` of the key that
/// holds the id now. PS-441 decides whether that attribution is acceptable; if
/// it decides to bind the device key, this test flips to `SenderMismatch`.
#[test]
fn a_first_blob_under_the_old_device_key_is_attributed_to_the_current_holder_of_the_device_id() {
    let old_alice = peer(ALICE_SEED, false);
    let new_alice = peer(ALICE_SEED, false);
    assert_eq!(old_alice.remote.device_id(), new_alice.remote.device_id());
    assert_ne!(old_alice.remote.key(), new_alice.remote.key());
    let bob = peer(BOB_SEED, false);
    let first_from_old = start(&old_alice.account, &bob).seal(b"old").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());

    let opened = inbox
        .open_from_device(&bob.account, &first_from_old, &new_alice.remote)
        .unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"old");
}

#[test]
fn a_replayed_device_bound_blob_is_refused() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let first = start(&alice.account, &bob).seal(b"once").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();

    let result = inbox.open_from_device(&bob.account, &first, &alice.remote);

    assert_eq!(
        result.err(),
        Some(CoreError::Crypto(CryptoError::DuplicateMessage))
    );
}

#[test]
fn a_blob_of_one_device_is_refused_for_another_device_id_of_the_same_account() {
    let alice = peer(ALICE_SEED, false);
    let alice_second_device = second_device_of(&alice);
    assert_eq!(alice.remote.account_id(), alice_second_device.account_id());
    assert_ne!(alice.remote.device_id(), alice_second_device.device_id());
    let bob = peer(BOB_SEED, false);
    let first = start(&alice.account, &bob)
        .seal(b"from device one")
        .unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());

    let result = inbox.open_from_device(&bob.account, &first, &alice_second_device);

    assert_eq!(result.err(), Some(CoreError::SenderMismatch));
    let opened = inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"from device one");
}

#[test]
fn a_bundle_of_one_device_is_refused_for_another_device_id_of_the_same_account() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let bob_second_device = second_device_of(&bob);

    let result = OutboundConversation::start_to_device(
        &alice.account,
        &bob_second_device,
        &bob.bundle,
        None,
        clock(),
    );

    assert_eq!(
        result.err(),
        Some(CoreError::Crypto(CryptoError::InvalidBundle))
    );
}

#[test]
fn a_blob_that_is_not_an_envelope_has_no_claimed_sender() {
    assert!(matches!(
        Inbox::peek_sender(b"not a blob"),
        Err(CoreError::Envelope(_))
    ));
}

// Card PS-163: a first message that does not open costs the held set nothing.

/// `blob` with the ciphertext of its envelope replaced by `ciphertext`.
fn with_ciphertext(blob: &[u8], ciphertext: Vec<u8>) -> Vec<u8> {
    let mut envelope = Envelope::decode(blob).unwrap();
    envelope.ciphertext = ciphertext;
    envelope.encode()
}

/// The ciphertexts a hostile mailbox writer can derive from a real first
/// message: garbled, truncated and bit-flipped in the body and in the MAC.
fn broken_ciphertexts(blob: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let ciphertext = Envelope::decode(blob).unwrap().ciphertext;
    let last = ciphertext.len() - 1;
    let flip = |at: usize| {
        let mut flipped = ciphertext.clone();
        flipped[at] ^= 0x01;
        flipped
    };
    let mut garbled = vec![3_u8];
    garbled.extend((0..last).map(|i| u8::try_from(i % 251).unwrap() ^ 0xa5));
    vec![
        ("garbled", garbled),
        ("truncated", ciphertext[..ciphertext.len() / 2].to_vec()),
        ("flipped in the body", flip(last / 2)),
        ("flipped in the MAC", flip(last)),
    ]
}

#[test]
fn a_first_blob_that_does_not_open_leaves_the_held_set_able_to_open_the_real_one() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let first = start(&alice.account, &bob).seal(b"the real one").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    let held_before = inbox.held_prekeys().one_time_prekey_ids();
    assert_eq!(held_before.len(), 1);

    for (name, ciphertext) in broken_ciphertexts(&first) {
        let broken = with_ciphertext(&first, ciphertext);
        let result = inbox.open_from_device(&bob.account, &broken, &alice.remote);
        assert!(result.is_err(), "{name} must not open");
        assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    }

    let opened = inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"the real one");
}

#[test]
fn a_first_blob_with_bad_padding_leaves_the_held_set_able_to_open_the_real_one() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let mut unpadded_session = Session::initiate_to_device_with_registration_id(
        &alice.account.identity().unwrap(),
        alice.account.device_id(),
        alice.account.registration_id(),
        &bob.remote,
        &bob.bundle,
        bob.one_time_prekey.as_ref(),
        clock(),
    )
    .unwrap();
    let unpadded = Envelope {
        sender_identity: alice.account.identity().unwrap().public_key().unwrap(),
        sender_device: alice.account.device_id(),
        ciphertext: unpadded_session.encrypt(b"no padding header").unwrap(),
    }
    .encode();
    let real = start(&alice.account, &bob).seal(b"padded").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    let result = inbox.open_from_device(&bob.account, &unpadded, &alice.remote);

    assert!(matches!(result, Err(CoreError::Padding(_))));
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    let opened = inbox
        .open_from_device(&bob.account, &real, &alice.remote)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"padded");
}

#[test]
fn a_forged_first_message_in_the_name_of_a_contact_leaves_the_held_set_able_to_open_the_real_one() {
    let alice = peer(ALICE_SEED, false);
    let mallory = peer(MALLORY_SEED, false);
    let bob = peer(BOB_SEED, true);
    let real = start(&alice.account, &bob).seal(b"from alice").unwrap();
    // Mallory's own first message to Bob, under Alice's name: the envelope
    // names Alice and her device, the key agreement inside is Mallory's.
    let from_mallory = start(&mallory.account, &bob).seal(b"from mallory").unwrap();
    let mut forged = Envelope::decode(&from_mallory).unwrap();
    forged.sender_identity = alice.account.identity().unwrap().public_key().unwrap();
    forged.sender_device = alice.remote.device_id();
    // The same first message from Alice's account on a device id she does not
    // have in the verified list.
    let mut wrong_device = Envelope::decode(&real).unwrap();
    wrong_device.sender_device = DeviceId::new(9).unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    let held_before = inbox.held_prekeys().one_time_prekey_ids();

    let wrong_key = inbox.open_from_device(&bob.account, &forged.encode(), &alice.remote);
    assert_eq!(
        wrong_key.err(),
        Some(CoreError::Crypto(CryptoError::UntrustedIdentity))
    );
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);
    let wrong_id = inbox.open_from_device(&bob.account, &wrong_device.encode(), &alice.remote);
    assert_eq!(wrong_id.err(), Some(CoreError::SenderMismatch));
    assert_eq!(inbox.held_prekeys().one_time_prekey_ids(), held_before);

    let opened = inbox
        .open_from_device(&bob.account, &real, &alice.remote)
        .unwrap();
    assert_eq!(opened.plaintext.as_slice(), b"from alice");
}

#[test]
fn a_replayed_first_message_whose_one_time_prekey_is_spent_is_refused_without_a_second_plaintext() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let first = start(&alice.account, &bob).seal(b"once").unwrap();
    let spent = claimed_prekey_id(&first).unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    // The prekey was spent before this inbox existed (PS-433 removed it from
    // the profile record and resealed): the first message finds nothing.
    assert!(inbox.remove_spent_one_time_prekey(spent));
    assert!(!inbox.remove_spent_one_time_prekey(spent));

    let result = inbox.open_from_device(&bob.account, &first, &alice.remote);

    assert!(
        matches!(result, Err(CoreError::Crypto(_))),
        "a typed crypto error, no plaintext"
    );
    assert!(!inbox.held_prekeys().one_time_prekey_ids().contains(&spent));
}

#[test]
fn the_held_set_keeps_the_spent_prekey_after_an_open_until_the_caller_removes_it() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, true);
    let first = start(&alice.account, &bob).seal(b"once").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    let opened = inbox
        .open_from_device(&bob.account, &first, &alice.remote)
        .unwrap();
    let spent = opened.spent_one_time_prekey.unwrap();
    assert!(inbox.held_prekeys().one_time_prekey_ids().contains(&spent));

    assert!(inbox.remove_spent_one_time_prekey(spent));

    assert_eq!(
        inbox.held_prekeys().one_time_prekey_ids(),
        Vec::<u32>::new()
    );
}
