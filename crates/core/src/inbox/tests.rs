// SPDX-License-Identifier: AGPL-3.0-only
//! The established path of the inbox: a message that is not a first message is
//! opened on the session a bound first message made. Core has no way to send on
//! that session yet (replies belong to the session-store cards), so the test
//! reaches into the inbox for it, which only a child module can do. Real
//! libsignal sessions and real signed records; no doubles.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::{
    device_auth::DeviceAuthKey,
    identity_records::{device_list::VerifiedDeviceList, identity_doc::VerifiedIdentityDoc},
    registration_id::RegistrationId,
    session::Session,
};

use super::*;
use crate::{
    frame,
    registration::{first_records, network_ids},
};

const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"9876543210zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkji";

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

/// One device with its published records, verified as a receiver verifies them.
struct Device {
    account: Account,
    auth_key: DeviceAuthKey,
    doc_bytes: Vec<u8>,
    list_bytes: Vec<u8>,
    list: VerifiedDeviceList,
    remote: RemoteDevice,
    bundle: pigeon_crypto::device_bundle::VerifiedDeviceBundle,
    private: Option<PrivatePrekeys>,
}

fn device(seed: &[u8; 64]) -> Device {
    let account = Account::from_seed_bytes(seed, RegistrationId::generate()).unwrap();
    let auth_key = DeviceAuthKey::generate_for_tests().unwrap();
    let networks = network_ids(&[b"public".to_vec()]).unwrap();
    let records = first_records(&account, &auth_key, networks, clock().as_ref()).unwrap();
    let doc = VerifiedIdentityDoc::verify(
        &records.identity_doc,
        &account.account_id().unwrap(),
        None,
        None,
    )
    .unwrap();
    let list = VerifiedDeviceList::verify(&records.device_list, doc.keys(), None).unwrap();
    let remote = list.active_device(account.device_id()).unwrap();
    let bundle = pigeon_crypto::device_bundle::VerifiedDeviceBundle::verify(
        &records.device_bundle,
        doc.keys(),
        &remote,
    )
    .unwrap();
    Device {
        account,
        auth_key,
        doc_bytes: records.identity_doc,
        list_bytes: records.device_list,
        list,
        remote,
        bundle,
        private: Some(records.private_prekeys),
    }
}

/// Alice's session with Bob and its first message, already framed and sealed.
fn first_message(alice: &Device, bob: &Device) -> (Session, Vec<u8>) {
    let mut session = Session::initiate_to_device_with_registration_id(
        &alice.account.identity().unwrap(),
        alice.account.device_id(),
        alice.account.registration_id(),
        &bob.remote,
        &bob.bundle,
        None,
        clock(),
    )
    .unwrap();
    let pending = session
        .session_binding(&alice.auth_key, &alice.list)
        .unwrap();
    let framed = frame::encode(
        pending.binding(),
        &alice.doc_bytes,
        &alice.list_bytes,
        b"first",
    )
    .unwrap();
    let ciphertext = pending
        .seal(&padding::pad_session_start(&framed).unwrap())
        .unwrap();
    (session, envelope_of(alice, ciphertext))
}

fn envelope_of(sender: &Device, ciphertext: Vec<u8>) -> Vec<u8> {
    Envelope {
        sender_identity: sender.account.identity().unwrap().public_key().unwrap(),
        sender_device: sender.account.device_id(),
        ciphertext,
    }
    .encode()
}

/// Bob's inbox after it bound Alice's first message, and Alice's session after
/// she decrypted Bob's reply, so her next message is a ratchet message.
fn established() -> (Device, Device, Inbox, Session) {
    let alice = device(ALICE_SEED);
    let mut bob = device(BOB_SEED);
    let mut inbox = Inbox::with_prekeys(bob.private.take().unwrap(), clock());
    let (mut at_alice, first) = first_message(&alice, &bob);
    let identity = bob.account.identity().unwrap();
    let pending = inbox
        .begin_first_message(&identity, bob.auth_key.public_key().unwrap(), &first, None)
        .unwrap();
    let bound = pending.bind(&alice.remote).unwrap();
    inbox.commit_first_message(bound);

    let key = (
        *alice.remote.account_id(),
        alice.remote.device_id(),
        *alice.remote.key(),
    );
    let at_bob = inbox.device_sessions.0.get_mut(&key).unwrap();
    let reply = at_bob.encrypt(b"reply").unwrap();
    at_alice.decrypt(&reply).unwrap();
    (alice, bob, inbox, at_alice)
}

#[test]
fn a_message_after_the_reply_is_opened_on_the_session_the_first_message_made() {
    let (alice, _bob, mut inbox, mut at_alice) = established();
    let padded = padding::pad(b"after the reply").unwrap();
    let ciphertext = at_alice.encrypt(&padded).unwrap();
    assert!(!session::starts_session(&ciphertext).unwrap());
    let sealed = envelope_of(&alice, ciphertext);

    let opened = inbox.open_established(&sealed, &alice.remote).unwrap();

    assert_eq!(opened.plaintext.as_slice(), b"after the reply");
    assert_eq!(opened.spent_one_time_prekey, None);
}

#[test]
fn the_established_path_refuses_a_sender_the_envelope_does_not_name() {
    let (alice, bob, mut inbox, mut at_alice) = established();
    let ciphertext = at_alice.encrypt(&padding::pad(b"x").unwrap()).unwrap();
    let sealed = envelope_of(&alice, ciphertext);

    let refused = inbox.open_established(&sealed, &bob.remote);

    assert_eq!(refused.err(), Some(CoreError::SenderMismatch));
}

#[test]
fn an_unpadded_plaintext_on_the_established_path_is_refused() {
    let (alice, _bob, mut inbox, mut at_alice) = established();
    let ciphertext = at_alice.encrypt(b"not padded").unwrap();
    let sealed = envelope_of(&alice, ciphertext);

    let refused = inbox.open_established(&sealed, &alice.remote);

    assert!(matches!(refused, Err(CoreError::Padding(_))));
}
