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
    assert_eq!(opened.as_slice(), b"PS305-first");

    let second = conversation.seal(b"PS305-second").unwrap();
    let opened = inbox
        .open_from_device(&bob.account, &second, &alice.remote)
        .unwrap();
    assert_eq!(opened.as_slice(), b"PS305-second");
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
    assert_eq!(opened.as_slice(), b"from alice");
}

#[test]
fn a_new_holder_of_a_device_id_does_not_reach_the_session_of_the_old_one() {
    let old_alice = peer(ALICE_SEED, false);
    // Same account and device id, another device key: the id was reused.
    let new_alice = peer(ALICE_SEED, false);
    assert_eq!(old_alice.remote.device_id(), new_alice.remote.device_id());
    assert_ne!(old_alice.remote.key(), new_alice.remote.key());
    let bob = peer(BOB_SEED, false);
    let first = start(&old_alice.account, &bob).seal(b"old").unwrap();
    let from_new = start(&new_alice.account, &bob).seal(b"new").unwrap();
    let mut inbox = Inbox::with_prekeys(bob.private_prekeys, clock());
    inbox
        .open_from_device(&bob.account, &first, &old_alice.remote)
        .unwrap();

    let result = inbox.open_from_device(&bob.account, &from_new, &new_alice.remote);

    assert_eq!(result.err(), Some(CoreError::NoPrekeysLeft));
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

    assert_eq!(opened.as_slice(), b"old");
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
    assert_eq!(opened.as_slice(), b"from device one");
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
