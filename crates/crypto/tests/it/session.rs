// SPDX-License-Identifier: AGPL-3.0-only
//! PQXDH session between two devices, through the public API only, with real
//! libsignal crypto and no mocks (card PS-014 criterion 2).

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::error::{CryptoError, DirectoryError};
use pigeon_crypto::prekeys::{PublicBundle, generate_prekeys_with_registration_id};
use pigeon_crypto::registration_id::RegistrationId;
use pigeon_crypto::session::binding::BindingError;
use pigeon_crypto::session::{
    CIPHERTEXT_OVERHEAD_BYTES, MAX_CIPHERTEXT_BYTES, MAX_PLAINTEXT_BYTES, Session,
};
use pigeon_proto::directory::DeviceBundle;
use support::{Peer, Published, SEED_V1, SEED_V2, SEED_V3, clock, payload_of};

/// Framing tags of `framing.rs`: a ratchet message and a session-starting message.
const TAG_RATCHET_MESSAGE: u8 = 2;
const TAG_SESSION_STARTING_MESSAGE: u8 = 3;

/// Alice (device 1, vector 1 seed) and Bob (device 2, vector 2 seed) with Bob's
/// signed device bundle already carried to Alice as bytes and verified for his
/// device in his `DeviceList`.
struct Pair {
    alice_peer: Peer,
    bob_peer: Peer,
    published: Published,
    alice: Session,
}

fn pair() -> Pair {
    let alice_peer = Peer::of(SEED_V1, 1);
    let bob_peer = Peer::of(SEED_V2, 2);
    let published = bob_peer.publish(true);
    let alice = alice_peer
        .initiate_to(&bob_peer, &published)
        .expect("initiate");
    Pair {
        alice_peer,
        bob_peer,
        published,
        alice,
    }
}

impl Pair {
    /// Alice seals `payload` as a session-starting message (with the CB1
    /// binding, the only way to send one).
    fn first(&mut self, payload: &[u8]) -> Vec<u8> {
        self.alice_peer.seal_first(&mut self.alice, payload)
    }

    /// Bob opens and binds a session-starting message, holding `held`. Returns
    /// his session and what he read.
    fn open(&self, held: &Vec<Session>, ciphertext: &[u8]) -> (Session, Vec<u8>) {
        let bound = self
            .bob_peer
            .open_first(&self.alice_peer, &self.published.private, held, ciphertext)
            .expect("the first message binds");
        let read = payload_of(&bound).to_vec();
        (bound.session, read)
    }

    /// Alice sends `payload` first and Bob opens it with nothing held.
    fn first_exchange(&mut self, payload: &[u8]) -> (Vec<u8>, Session, Vec<u8>) {
        let ciphertext = self.first(payload);
        let (bob, read) = self.open(&Vec::new(), &ciphertext);
        (ciphertext, bob, read)
    }
}

#[test]
fn alice_and_bob_establish_a_pqxdh_session_and_exchange_three_messages_each_way() {
    let mut pair = pair();
    let to_bob = [&b"hello bob"[..], b"second from alice", b"third from alice"];
    let to_alice = [&b"hello alice"[..], b"second from bob", b"third from bob"];
    let (first, mut bob, _) = pair.first_exchange(to_bob[0]);
    assert_eq!(first[0], TAG_SESSION_STARTING_MESSAGE);
    let mut alice = pair.alice;

    for round in 0..3 {
        if round > 0 {
            let ciphertext = alice.encrypt(to_bob[round]).expect("alice encrypts");
            assert_eq!(
                ciphertext[0], TAG_RATCHET_MESSAGE,
                "alice's message {round}"
            );
            assert_eq!(
                &*bob.decrypt(&ciphertext).expect("bob decrypts"),
                to_bob[round]
            );
        }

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
    let mut pair = pair();
    let plaintext = b"a distinctive canary plaintext for the scan";
    let ciphertext = pair.first(plaintext);
    assert!(
        !ciphertext
            .windows(plaintext.len())
            .any(|window| window == plaintext),
        "plaintext bytes must not appear in the ciphertext"
    );
}

#[test]
fn several_messages_before_any_reply_all_decrypt_and_out_of_order_too() {
    let mut pair = pair();
    let first = pair.first(b"one");
    let second = pair.first(b"two");
    let third = pair.first(b"three");

    // Every message sent before a reply is session-starting, carries its own
    // binding and goes through bind (V5); arrival order is free.
    let mut held = Vec::new();
    for (ciphertext, expected) in [(&second, &b"two"[..]), (&first, b"one"), (&third, b"three")] {
        let (bob, read) = pair.open(&held, ciphertext);
        assert_eq!(read, expected);
        held = vec![bob];
    }
}

#[test]
fn an_empty_plaintext_round_trips() {
    let mut pair = pair();
    let (_, _, read) = pair.first_exchange(&[]);
    assert_eq!(read, Vec::<u8>::new());
}

#[test]
fn a_replayed_ciphertext_is_refused() {
    let mut pair = pair();
    let (_, mut bob, _) = pair.first_exchange(b"once");
    let reply = bob.encrypt(b"ack").expect("encrypts");
    pair.alice.decrypt(&reply).expect("alice decrypts");
    let second = pair.alice.encrypt(b"twice").expect("encrypts");
    bob.decrypt(&second).expect("ratchet message");

    assert_eq!(
        bob.decrypt(&second).err(),
        Some(CryptoError::DuplicateMessage)
    );
}

#[test]
fn a_tampered_ciphertext_is_refused_and_the_session_keeps_working() {
    let mut pair = pair();
    let (_, mut bob, _) = pair.first_exchange(b"opening");
    let reply = bob.encrypt(b"reply").expect("encrypts");
    pair.alice.decrypt(&reply).expect("alice decrypts");

    let message = pair.alice.encrypt(b"authentic").expect("encrypts");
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
    let mut pair = pair();
    let (_, mut bob, _) = pair.first_exchange(b"opening");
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
    let mut pair = pair();
    let (_, mut bob, _) = pair.first_exchange(b"opening");
    assert_eq!(
        bob.encrypt(&vec![0; MAX_PLAINTEXT_BYTES + 1]).err(),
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
    let mut pair = pair();
    // The test frame is the 64 binding bytes then the payload, so the payload
    // that makes the plaintext the largest one is 64 bytes shorter.
    let plaintext = vec![0x5a; MAX_PLAINTEXT_BYTES - 64];
    let ciphertext = pair.first(&plaintext);

    assert_eq!(ciphertext[0], TAG_SESSION_STARTING_MESSAGE);
    assert!(
        ciphertext.len() <= MAX_CIPHERTEXT_BYTES,
        "a session-starting message of {} bytes must fit the {MAX_CIPHERTEXT_BYTES}-byte blob",
        ciphertext.len()
    );
    let overhead = ciphertext.len() - MAX_PLAINTEXT_BYTES;
    assert!(
        overhead + PADDING_HEADER_ROOM_BYTES <= CIPHERTEXT_OVERHEAD_BYTES,
        "first-message overhead {overhead} leaves too little of the reserve for the padding header"
    );
    let (_, read) = pair.open(&Vec::new(), &ciphertext);
    assert_eq!(read, plaintext);
}

#[test]
fn the_largest_plaintext_fits_the_largest_blob_after_a_normal_ratchet_message() {
    let mut pair = pair();
    // Complete the handshake in both directions so that Alice sends ratchet messages.
    let (_, mut bob, _) = pair.first_exchange(b"opening");
    let reply = bob.encrypt(b"reply").expect("encrypts");
    pair.alice.decrypt(&reply).expect("alice decrypts");

    let plaintext = vec![0xa5; MAX_PLAINTEXT_BYTES];
    let ciphertext = pair
        .alice
        .encrypt(&plaintext)
        .expect("encrypts at the limit");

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

/// The bundle of `peer` with its published bytes edited by `edit`, signed by the
/// device key of `peer` as a device that signs whatever it is given would.
/// The edit happens inside the libsignal layout of `PublicBundle::to_bytes`.
fn edited_and_signed(peer: &Peer, edit: impl FnOnce(&mut Vec<u8>)) -> DeviceBundle {
    let (bundle, _) = generate_prekeys_with_registration_id(
        &peer.identity,
        peer.device_id,
        RegistrationId::generate(),
        clock().as_ref(),
    )
    .expect("bundle");
    let mut bytes = bundle.to_bytes().expect("bytes");
    edit(&mut bytes);
    let edited = PublicBundle::from_bytes(&bytes).expect("still parses");
    peer.sign(&edited)
}

// The three tests below move the refusal to the only way into a session now: a
// `VerifiedDeviceBundle`. A bundle with a bad prekey signature or another
// account is refused by `VerifiedDeviceBundle::verify` and never reaches a
// constructor, so the device-bound form has no `CryptoError` to return for it.

#[test]
fn initiate_refuses_a_bundle_with_a_forged_kyber_signature() {
    let bob = Peer::of(SEED_V2, 2);
    let forged = edited_and_signed(&bob, |bytes| {
        // Layout: ... kyber_prekey_signature(64) | identity_key(33) at the end.
        let signature_start = bytes.len() - 33 - 64;
        bytes[signature_start] ^= 0x01;
    });

    assert_eq!(
        bob.verify(&forged).err(),
        Some(DirectoryError::InvalidSignature)
    );
    // The control: the same helper without the edit verifies, so the refusal
    // comes from the flipped byte and not from the helper.
    bob.verify(&edited_and_signed(&bob, |_| {}))
        .expect("an unedited bundle verifies");
}

#[test]
fn initiate_refuses_a_bundle_with_a_forged_signed_prekey_signature() {
    let bob = Peer::of(SEED_V2, 2);
    let forged = edited_and_signed(&bob, |bytes| {
        // version(1) reg(4) dev(1) presence(1) otk id(4) otk(33) signed id(4) signed(33) | signature
        let signature_start = 1 + 4 + 1 + 1 + 4 + 33 + 4 + 33;
        bytes[signature_start] ^= 0x01;
    });

    assert_eq!(
        bob.verify(&forged).err(),
        Some(DirectoryError::InvalidSignature)
    );
    // The control: the same helper without the edit verifies, so the refusal
    // comes from the flipped byte and not from the helper.
    bob.verify(&edited_and_signed(&bob, |_| {}))
        .expect("an unedited bundle verifies");
}

#[test]
fn initiate_refuses_a_bundle_whose_identity_key_was_swapped() {
    let bob = Peer::of(SEED_V2, 2);
    let mallory = Peer::of(SEED_V3, 2);
    // Bob's bundle with Mallory's identity key swapped in; Mallory's device key
    // signs the result.
    let mallory_key = mallory
        .identity
        .public_key()
        .expect("public key")
        .serialize();
    let swapped = {
        let (bundle, _) = generate_prekeys_with_registration_id(
            &bob.identity,
            bob.device_id,
            RegistrationId::generate(),
            clock().as_ref(),
        )
        .expect("bundle");
        let mut bytes = bundle.to_bytes().expect("bytes");
        let identity_start = bytes.len() - 33;
        bytes[identity_start..].copy_from_slice(&mallory_key);
        let parsed = PublicBundle::from_bytes(&bytes).expect("a valid key, wrong signer");
        mallory.sign(&parsed)
    };

    // Alice means to talk to the account of the swapped-in key: the bundle names
    // it, but Bob's prekey signatures do not verify under it.
    assert_eq!(
        mallory.verify(&swapped).err(),
        Some(DirectoryError::InvalidSignature)
    );
    // Alice means to talk to Bob: the swapped bundle is not Bob's.
    assert_eq!(
        bob.verify(&swapped).err(),
        Some(DirectoryError::WrongAccount)
    );
}

/// SL-PS014 finding 1: a bundle that Mallory generated and signed herself is
/// honest and internally consistent; only the binding to the account Alice
/// means to reach can refuse it.
#[test]
fn initiate_refuses_mallorys_honest_bundle_when_alice_means_to_reach_bob() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let mallory = Peer::of(SEED_V3, 2);
    let (public, _) = mallory.static_prekeys();
    let wire = mallory.sign(&public);
    let mallorys = mallory.publish(true);

    // Alice verifies against the account she means to reach: refused, though
    // nothing in the bundle is malformed.
    assert_eq!(bob.verify(&wire).err(), Some(DirectoryError::WrongAccount));
    // A bundle that was verified for Mallory's device cannot start a session
    // with Bob's device either.
    assert_eq!(
        Session::initiate_to_device_with_registration_id(
            &alice.identity,
            alice.device_id,
            RegistrationId::generate(),
            &bob.contact,
            &mallorys.bundle,
            mallorys.one_time.as_ref(),
            clock()
        )
        .err(),
        Some(CryptoError::InvalidBundle)
    );
    // The control: the very same bundle is accepted when Alice means to reach Mallory.
    alice
        .initiate_to(&mallory, &mallorys)
        .expect("the bundle is honest, so only the binding made the difference");
}

#[test]
fn a_session_starting_message_from_another_identity_than_expected_is_refused() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let mallory = Peer::of(SEED_V3, 1);
    let published = bob.publish(true);

    // Mallory starts a session with Bob's bundle...
    let mut mallory_session = mallory.initiate_to(&bob, &published).expect("initiate");
    let forged = mallory.seal_first(&mut mallory_session, b"I am alice");

    // ...but Bob's envelope says the sender is Alice.
    assert_eq!(
        bob.open_first(&alice, &published.private, &Vec::new(), &forged)
            .err(),
        Some(BindingError::Crypto(CryptoError::UntrustedIdentity))
    );
}

#[test]
fn a_one_time_prekey_starts_only_one_session() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let mut alice_session = alice.initiate_to(&bob, &published).expect("ok");

    let first = alice.seal_first(&mut alice_session, b"first");
    let bound = bob
        .open_first(&alice, &published.private, &Vec::new(), &first)
        .expect("first delivery");
    // The same session-starting bytes again, opened on the record the first
    // delivery made: the message is a replay.
    assert_eq!(
        bob.open_first(&alice, &published.private, &vec![bound.session], &first)
            .err(),
        Some(BindingError::Crypto(CryptoError::DuplicateMessage))
    );
}

// ML-KEM-1024 in the session (ADR 0012 section 4 card PQ-15): the Kyber prekey
// and the KEM ciphertext of PQXDH carry the type byte `0x0A`, read from the
// public bytes only.

/// The Kyber key's type byte in `PublicBundle::to_bytes` without a one-time
/// prekey: version, registration id, device, presence, signed prekey (id, key,
/// signature), then the Kyber prekey id.
const KYBER_KEY_IN_BUNDLE_AT: usize = 1 + 4 + 1 + 1 + (4 + 33 + 64) + 4;

/// The `kyber_ciphertext` field of libsignal's `PreKeySignalMessage` protobuf
/// (`rust/protocol/src/proto/wire.proto` at `b2a5c30`): field 8,
/// length-delimited.
const KYBER_CIPHERTEXT_FIELD: u64 = 8;
/// Protobuf wire types of the fields a `PreKeySignalMessage` holds: varint
/// (the ids) and length-delimited (keys, ciphertext, the inner message).
const WIRE_TYPE_VARINT: u64 = 0;
const WIRE_TYPE_LENGTH_DELIMITED: u64 = 2;
/// The serialized KEM ciphertext: the type byte, then the 1568 bytes of an
/// ML-KEM-1024 (or round-3 `Kyber1024`) ciphertext.
const KEM_CIPHERTEXT_BYTES: usize = 1 + 1568;

/// Reads the protobuf varint at `*at` and moves `*at` past it; `None` when the
/// bytes end inside it or it is longer than ten bytes.
fn read_varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0_u64;
    for shift in (0..70).step_by(7) {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Where the KEM ciphertext's type byte is in a framed session-starting
/// message (framing tag, libsignal version byte, protobuf). prost writes the
/// fields in the order of their numbers, so the ciphertext (field 8) comes
/// after the inner `SignalMessage` (field 4), at an offset that depends on the
/// message. The walk reads the top-level fields one by one, so bytes inside
/// another field can never be taken for the ciphertext.
fn kem_ciphertext_type_at(message: &[u8]) -> usize {
    let mut at = 2;
    while at < message.len() {
        let key = read_varint(message, &mut at).expect("a field key");
        let (field, wire_type) = (key >> 3, key & 0x7);
        if wire_type == WIRE_TYPE_VARINT {
            read_varint(message, &mut at).expect("a varint field");
            continue;
        }
        assert_eq!(wire_type, WIRE_TYPE_LENGTH_DELIMITED, "field {field}");
        let length = usize::try_from(read_varint(message, &mut at).expect("a length"))
            .expect("a length that fits");
        if field == KYBER_CIPHERTEXT_FIELD {
            assert_eq!(length, KEM_CIPHERTEXT_BYTES, "the KEM ciphertext length");
            return at;
        }
        at += length;
    }
    unreachable!("the message carries a KEM ciphertext")
}

#[test]
fn a_full_mlkem1024_session_runs_pqxdh_and_first_messages() {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let bundle = published
        .bundle
        .public_bundle(None)
        .expect("bundle")
        .to_bytes()
        .expect("bytes");
    assert_eq!(bundle[KYBER_KEY_IN_BUNDLE_AT], 0x0A, "Bob's Kyber prekey");

    let mut at_alice = alice.initiate_to(&bob, &published).expect("initiate");
    let first = alice.seal_first(&mut at_alice, b"hello bob");
    assert_eq!(first[0], TAG_SESSION_STARTING_MESSAGE);
    assert_eq!(
        first[kem_ciphertext_type_at(&first)],
        0x0A,
        "the KEM ciphertext"
    );
    let bound = bob
        .open_first(&alice, &published.private, &Vec::new(), &first)
        .expect("the first message binds");
    assert_eq!(payload_of(&bound), b"hello bob");

    let mut at_bob = bound.session;
    let reply = at_bob.encrypt(b"hello alice").expect("bob replies");
    assert_eq!(reply[0], TAG_RATCHET_MESSAGE);
    assert_eq!(
        &*at_alice.decrypt(&reply).expect("alice reads"),
        b"hello alice"
    );
    let next = at_alice.encrypt(b"second").expect("alice sends again");
    assert_eq!(&*at_bob.decrypt(&next).expect("bob reads"), b"second");

    // The PQ-2 floor (PQXDH and SPQR): the import refuses a record below it.
    for (owner, peer, session) in [(&bob, &alice, &at_bob), (&alice, &bob, &at_alice)] {
        let record = session.export_record().expect("exports");
        Session::import_record(
            &owner.identity,
            owner.device_id,
            RegistrationId::generate(),
            &peer.contact,
            record,
            clock(),
        )
        .expect("the record meets the session floor");
    }
}

/// A session-starting message whose KEM ciphertext says round-3 `Kyber1024`
/// (`0x08`) against Bob's ML-KEM-1024 prekey is refused (libsignal
/// `WrongKEMKeyType`), and Bob's prekeys still open the honest message after
/// it: the refusal consumed nothing.
#[test]
fn a_session_start_with_a_kyber1024_ciphertext_against_an_mlkem_prekey_is_refused_and_changes_no_store()
 {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let mut at_alice = alice.initiate_to(&bob, &published).expect("initiate");
    let first = alice.seal_first(&mut at_alice, b"hello bob");
    let type_at = kem_ciphertext_type_at(&first);
    assert_eq!(first[type_at], 0x0A);
    let mut stale = first.clone();
    stale[type_at] = 0x08;

    assert_eq!(
        bob.open_first(&alice, &published.private, &Vec::new(), &stale)
            .err(),
        Some(BindingError::Crypto(CryptoError::MalformedMessage)),
        "a Kyber1024 ciphertext is refused as peer input"
    );
    let bound = bob
        .open_first(&alice, &published.private, &Vec::new(), &first)
        .expect("the honest message still binds");
    assert_eq!(payload_of(&bound), b"hello bob");
}
