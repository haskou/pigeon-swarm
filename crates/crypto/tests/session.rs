// SPDX-License-Identifier: AGPL-3.0-only
//! PQXDH session between two devices, through the public API only, with real
//! libsignal crypto and no mocks (card PS-014 criterion 2).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use pigeon_crypto::account::AccountId;
use pigeon_crypto::device::DeviceId;
use pigeon_crypto::error::CryptoError;
use pigeon_crypto::identity::IdentityPrivateKey;
use pigeon_crypto::prekeys::{PublicBundle, generate_prekeys_with_registration_id};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::{
    CIPHERTEXT_OVERHEAD_BYTES, MAX_CIPHERTEXT_BYTES, MAX_PLAINTEXT_BYTES, Session,
};
use support::{SEED_V1, SEED_V2, SEED_V3, clock, identity_of};

/// Framing tags of `framing.rs`: a ratchet message and a session-starting message.
const TAG_RATCHET_MESSAGE: u8 = 2;
const TAG_SESSION_STARTING_MESSAGE: u8 = 3;

fn device(id: u8) -> DeviceId {
    DeviceId::new(id).expect("valid device id")
}

fn account_of(identity: &IdentityPrivateKey) -> AccountId {
    AccountId::of(&identity.public_key().expect("public key"))
}

/// Alice (device 1, vector 1 seed) and Bob (device 2, vector 2 seed) with Bob's
/// bundle already carried to Alice as bytes.
struct Pair {
    alice: Session,
    bob: Session,
}

fn pair() -> Pair {
    let alice_identity = identity_of(SEED_V1);
    let bob_identity = identity_of(SEED_V2);
    let (bundle, private) = generate_prekeys_with_registration_id(
        &bob_identity,
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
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
    Pair { alice, bob }
}

#[test]
fn alice_and_bob_establish_a_pqxdh_session_and_exchange_three_messages_each_way() {
    let Pair { mut alice, mut bob } = pair();
    let to_bob = [&b"hello bob"[..], b"second from alice", b"third from alice"];
    let to_alice = [&b"hello alice"[..], b"second from bob", b"third from bob"];

    for round in 0..3 {
        let ciphertext = alice.encrypt(to_bob[round]).expect("alice encrypts");
        let expected_tag = if round == 0 {
            TAG_SESSION_STARTING_MESSAGE
        } else {
            TAG_RATCHET_MESSAGE
        };
        assert_eq!(ciphertext[0], expected_tag, "alice's message {round}");
        assert_eq!(
            &*bob.decrypt(&ciphertext).expect("bob decrypts"),
            to_bob[round]
        );

        let reply = bob.encrypt(to_alice[round]).expect("bob encrypts");
        assert_eq!(reply[0], TAG_RATCHET_MESSAGE, "bob's message {round}");
        assert_eq!(
            &*alice.decrypt(&reply).expect("alice decrypts"),
            to_alice[round]
        );
    }
}

#[test]
fn the_ciphertext_does_not_contain_the_plaintext() {
    let Pair { mut alice, .. } = pair();
    let plaintext = b"a distinctive canary plaintext for the scan";
    let ciphertext = alice.encrypt(plaintext).expect("encrypts");
    assert!(
        !ciphertext
            .windows(plaintext.len())
            .any(|window| window == plaintext),
        "plaintext bytes must not appear in the ciphertext"
    );
}

#[test]
fn several_messages_before_any_reply_all_decrypt_and_out_of_order_too() {
    let Pair { mut alice, mut bob } = pair();
    let first = alice.encrypt(b"one").expect("encrypts");
    let second = alice.encrypt(b"two").expect("encrypts");
    let third = alice.encrypt(b"three").expect("encrypts");

    // Every message sent before a reply starts a session; arrival order is free.
    assert_eq!(&*bob.decrypt(&second).expect("second first"), b"two");
    assert_eq!(&*bob.decrypt(&first).expect("then the first"), b"one");
    assert_eq!(&*bob.decrypt(&third).expect("then the third"), b"three");
}

#[test]
fn an_empty_plaintext_round_trips() {
    let Pair { mut alice, mut bob } = pair();
    let ciphertext = alice.encrypt(&[]).expect("encrypts");
    assert!(bob.decrypt(&ciphertext).expect("decrypts").is_empty());
}

#[test]
fn a_replayed_ciphertext_is_refused() {
    let Pair { mut alice, mut bob } = pair();
    let first = alice.encrypt(b"once").expect("encrypts");
    bob.decrypt(&first).expect("first delivery");
    let reply = bob.encrypt(b"ack").expect("encrypts");
    alice.decrypt(&reply).expect("alice decrypts");
    let second = alice.encrypt(b"twice").expect("encrypts");
    bob.decrypt(&second).expect("ratchet message");

    assert_eq!(
        bob.decrypt(&second).err(),
        Some(CryptoError::DuplicateMessage)
    );
}

#[test]
fn a_tampered_ciphertext_is_refused_and_the_session_keeps_working() {
    let Pair { mut alice, mut bob } = pair();
    let opening = alice.encrypt(b"opening").expect("encrypts");
    bob.decrypt(&opening).expect("opening");
    let reply = bob.encrypt(b"reply").expect("encrypts");
    alice.decrypt(&reply).expect("alice decrypts");

    let message = alice.encrypt(b"authentic").expect("encrypts");
    let mut tampered = message.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01; // inside the MAC
    assert_eq!(
        bob.decrypt(&tampered).err(),
        Some(CryptoError::DecryptionFailed)
    );
    assert_eq!(&*bob.decrypt(&message).expect("the original"), b"authentic");
}

#[test]
fn garbage_empty_and_unknown_tag_inputs_are_malformed() {
    let Pair { mut bob, .. } = pair();
    for (name, input) in [
        ("empty", Vec::new()),
        ("unknown tag", vec![9, 1, 2, 3]),
        (
            "session tag with garbage",
            vec![TAG_SESSION_STARTING_MESSAGE, 0, 0, 0],
        ),
        (
            "ratchet tag with garbage",
            vec![TAG_RATCHET_MESSAGE, 0, 0, 0],
        ),
    ] {
        assert_eq!(
            bob.decrypt(&input).err(),
            Some(CryptoError::MalformedMessage),
            "{name}"
        );
    }
}

#[test]
fn oversized_plaintext_and_ciphertext_are_refused_before_any_work() {
    let Pair { mut alice, mut bob } = pair();
    assert_eq!(
        alice.encrypt(&vec![0; MAX_PLAINTEXT_BYTES + 1]).err(),
        Some(CryptoError::MessageTooLarge)
    );
    assert_eq!(
        bob.decrypt(&vec![TAG_RATCHET_MESSAGE; MAX_CIPHERTEXT_BYTES + 1])
            .err(),
        Some(CryptoError::MessageTooLarge)
    );
}

/// Half of the overhead reserve must stay free after libsignal's own framing:
/// that half is the room for the header of the padding scheme (spec 4.5 fills
/// the stored blob up to 4, 16, 64 or 256 KiB).
const PADDING_HEADER_ROOM_BYTES: usize = CIPHERTEXT_OVERHEAD_BYTES / 2;

#[test]
fn the_derivation_of_the_plaintext_limit_is_the_largest_blob_minus_the_overhead() {
    const LARGEST_BLOB_BYTES: usize = 256 * 1024; // spec 4.5
    assert_eq!(
        MAX_PLAINTEXT_BYTES,
        LARGEST_BLOB_BYTES - CIPHERTEXT_OVERHEAD_BYTES
    );
    assert_eq!(MAX_CIPHERTEXT_BYTES, LARGEST_BLOB_BYTES);
}

#[test]
fn the_largest_plaintext_fits_the_largest_blob_after_a_session_starting_message() {
    let Pair { mut alice, mut bob } = pair();
    let plaintext = vec![0x5a; MAX_PLAINTEXT_BYTES];
    let ciphertext = alice.encrypt(&plaintext).expect("encrypts at the limit");

    assert_eq!(ciphertext[0], TAG_SESSION_STARTING_MESSAGE);
    assert!(
        ciphertext.len() <= MAX_CIPHERTEXT_BYTES,
        "a session-starting message of {} bytes must fit the {MAX_CIPHERTEXT_BYTES}-byte blob",
        ciphertext.len()
    );
    let overhead = ciphertext.len() - plaintext.len();
    assert!(
        overhead + PADDING_HEADER_ROOM_BYTES <= CIPHERTEXT_OVERHEAD_BYTES,
        "first-message overhead {overhead} leaves too little of the reserve for the padding header"
    );
    assert_eq!(
        &*bob.decrypt(&ciphertext).expect("decrypts"),
        &plaintext[..]
    );
}

#[test]
fn the_largest_plaintext_fits_the_largest_blob_after_a_normal_ratchet_message() {
    let Pair { mut alice, mut bob } = pair();
    // Complete the handshake in both directions so that Alice sends ratchet messages.
    let opening = alice.encrypt(b"opening").expect("encrypts");
    bob.decrypt(&opening).expect("bob decrypts");
    let reply = bob.encrypt(b"reply").expect("encrypts");
    alice.decrypt(&reply).expect("alice decrypts");

    let plaintext = vec![0xa5; MAX_PLAINTEXT_BYTES];
    let ciphertext = alice.encrypt(&plaintext).expect("encrypts at the limit");

    assert_eq!(ciphertext[0], TAG_RATCHET_MESSAGE);
    assert!(
        ciphertext.len() <= MAX_CIPHERTEXT_BYTES,
        "a ratchet message of {} bytes must fit the {MAX_CIPHERTEXT_BYTES}-byte blob",
        ciphertext.len()
    );
    let overhead = ciphertext.len() - plaintext.len();
    assert!(
        overhead + PADDING_HEADER_ROOM_BYTES <= CIPHERTEXT_OVERHEAD_BYTES,
        "ratchet-message overhead {overhead} leaves too little of the reserve for the padding header"
    );
    assert_eq!(
        &*bob.decrypt(&ciphertext).expect("decrypts"),
        &plaintext[..]
    );
}

#[test]
fn initiate_refuses_a_bundle_with_a_forged_kyber_signature() {
    let alice_identity = identity_of(SEED_V1);
    let bob_account = account_of(&identity_of(SEED_V2));
    let (bundle, _) = generate_prekeys_with_registration_id(
        &identity_of(SEED_V2),
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
    let mut bytes = bundle.to_bytes().expect("bytes");
    // Layout: ... kyber_prekey_signature(64) | identity_key(33) at the end.
    let signature_start = bytes.len() - 33 - 64;
    bytes[signature_start] ^= 0x01;
    let forged = PublicBundle::from_bytes(&bytes).expect("still parses");

    assert_eq!(
        Session::initiate_with_registration_id(
            &alice_identity,
            device(1),
            RegistrationId::generate(),
            &bob_account,
            &forged,
            clock()
        )
        .err(),
        Some(CryptoError::InvalidBundle)
    );
}

#[test]
fn initiate_refuses_a_bundle_with_a_forged_signed_prekey_signature() {
    let alice_identity = identity_of(SEED_V1);
    let bob_account = account_of(&identity_of(SEED_V2));
    let (bundle, _) = generate_prekeys_with_registration_id(
        &identity_of(SEED_V2),
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
    let mut bytes = bundle.to_bytes().expect("bytes");
    // version(1) reg(4) dev(1) presence(1) otk id(4) otk(33) signed id(4) signed(33) | signature
    let signature_start = 1 + 4 + 1 + 1 + 4 + 33 + 4 + 33;
    bytes[signature_start] ^= 0x01;
    let forged = PublicBundle::from_bytes(&bytes).expect("still parses");

    assert_eq!(
        Session::initiate_with_registration_id(
            &alice_identity,
            device(1),
            RegistrationId::generate(),
            &bob_account,
            &forged,
            clock()
        )
        .err(),
        Some(CryptoError::InvalidBundle)
    );
}

#[test]
fn initiate_refuses_a_bundle_whose_identity_key_was_swapped() {
    let alice_identity = identity_of(SEED_V1);
    let (bundle, _) = generate_prekeys_with_registration_id(
        &identity_of(SEED_V2),
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
    let mut bytes = bundle.to_bytes().expect("bytes");
    let mallory = identity_of(SEED_V3)
        .public_key()
        .expect("public key")
        .serialize();
    let identity_start = bytes.len() - 33;
    bytes[identity_start..].copy_from_slice(&mallory);
    let swapped = PublicBundle::from_bytes(&bytes).expect("a valid key, wrong signer");

    // Alice means to talk to the account of the swapped-in key: the bundle names
    // it, but Bob's signatures do not verify under it.
    assert_eq!(
        Session::initiate_with_registration_id(
            &alice_identity,
            device(1),
            RegistrationId::generate(),
            &account_of(&identity_of(SEED_V3)),
            &swapped,
            clock()
        )
        .err(),
        Some(CryptoError::InvalidBundle)
    );
    // Alice means to talk to Bob: the swapped bundle is not Bob's.
    assert_eq!(
        Session::initiate_with_registration_id(
            &alice_identity,
            device(1),
            RegistrationId::generate(),
            &account_of(&identity_of(SEED_V2)),
            &swapped,
            clock()
        )
        .err(),
        Some(CryptoError::UntrustedIdentity)
    );
}

/// SL-PS014 finding 1: a bundle that Mallory generated and signed herself is
/// honest and internally consistent; only the binding to the account Alice
/// means to reach can refuse it.
#[test]
fn initiate_refuses_mallorys_honest_bundle_when_alice_means_to_reach_bob() {
    let alice_identity = identity_of(SEED_V1);
    let bob_account = account_of(&identity_of(SEED_V2));
    let mallory_identity = identity_of(SEED_V3);
    let (mallorys_bundle, _) = generate_prekeys_with_registration_id(
        &mallory_identity,
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
    // Carried over the wire like any bundle, to show that nothing in it is malformed.
    let received =
        PublicBundle::from_bytes(&mallorys_bundle.to_bytes().expect("bytes")).expect("parses");

    assert_eq!(
        Session::initiate_with_registration_id(
            &alice_identity,
            device(1),
            RegistrationId::generate(),
            &bob_account,
            &received,
            clock()
        )
        .err(),
        Some(CryptoError::UntrustedIdentity)
    );
    // The control: the very same bundle is accepted when Alice means to reach Mallory.
    Session::initiate_with_registration_id(
        &alice_identity,
        device(1),
        RegistrationId::generate(),
        &account_of(&mallory_identity),
        &received,
        clock(),
    )
    .expect("the bundle is honest, so only the binding made the difference");
}

#[test]
fn a_session_starting_message_from_another_identity_than_expected_is_refused() {
    let alice_identity = identity_of(SEED_V1);
    let bob_identity = identity_of(SEED_V2);
    let mallory_identity = identity_of(SEED_V3);
    let (bundle, private) = generate_prekeys_with_registration_id(
        &bob_identity,
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");

    // Mallory starts a session with Bob's bundle...
    let mut mallory = Session::initiate_with_registration_id(
        &mallory_identity,
        device(1),
        RegistrationId::generate(),
        &account_of(&bob_identity),
        &bundle,
        clock(),
    )
    .expect("initiate");
    let forged = mallory.encrypt(b"I am alice").expect("encrypts");
    // ...but Bob's envelope says the sender is Alice.
    let mut bob = Session::accept(
        &bob_identity,
        &private,
        &account_of(&alice_identity),
        device(1),
        clock(),
    )
    .expect("accept");

    assert_eq!(
        bob.decrypt(&forged).err(),
        Some(CryptoError::UntrustedIdentity)
    );
}

#[test]
fn a_one_time_prekey_starts_only_one_session() {
    let alice_identity = identity_of(SEED_V1);
    let bob_identity = identity_of(SEED_V2);
    let (bundle, private) = generate_prekeys_with_registration_id(
        &bob_identity,
        device(2),
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
    let mut alice = Session::initiate_with_registration_id(
        &alice_identity,
        device(1),
        RegistrationId::generate(),
        &account_of(&bob_identity),
        &bundle,
        clock(),
    )
    .expect("ok");
    let mut bob = Session::accept(
        &bob_identity,
        &private,
        &account_of(&alice_identity),
        device(1),
        clock(),
    )
    .expect("accept");

    let first = alice.encrypt(b"first").expect("encrypts");
    bob.decrypt(&first).expect("first delivery");
    // The same session-starting bytes again: the one-time prekey is gone and the
    // message is a replay.
    assert_eq!(
        bob.decrypt(&first).err(),
        Some(CryptoError::DuplicateMessage)
    );
}
