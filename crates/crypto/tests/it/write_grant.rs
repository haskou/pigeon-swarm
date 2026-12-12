// SPDX-License-Identifier: AGPL-3.0-only
//! The write grant end to end through the public API (ADR 0021 sections 2.5
//! and 2.6): the owner exports the private write key only into a
//! `SecretPayload` that a real libsignal session encrypts; the grantee decrypts
//! it, reads the record, checks it against the registration and writes with it.
//! Real PQXDH sessions, real mailbox and write keys, no doubles.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions: a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use crate::support;

use pigeon_crypto::kdf::UnlockBudget;
use pigeon_crypto::kdf::cost::test_cost;
use pigeon_crypto::local_protection::{
    PasswordRule, UnlockEnvironment, UpgradeGate, create_password_only,
};
use pigeon_crypto::mailbox_key::MailboxKey;
use pigeon_crypto::mailbox_registration::MailboxRegistration;
use pigeon_crypto::mailbox_write_key::MailboxWriteKey;
use pigeon_crypto::mailbox_write_proof::{BlobDigest, MailboxWriteProof};
use pigeon_crypto::password::Password;
use pigeon_crypto::received_write_key::ReceivedWriteKey;
use pigeon_crypto::secret_payload::SecretPayload;
use pigeon_crypto::session::Session;
use pigeon_crypto::session::binding::SessionBinding;
use pigeon_crypto::session::first_message::{ReceiverDevice, UnboundFirstMessage};
use pigeon_crypto::write_grant::{GrantNode, ReceivedWriteGrant, WriteGrant, WriteGrantError};
use pigeon_platform::memory::{MemInfo, MemoryProbe};
use pigeon_platform::monotonic::ManualMonotonicClock;
use pigeon_proto::identity_records::NetworkId;
use pigeon_proto::mailbox_id::MailboxId;
use support::{Peer, SEED_V1, SEED_V2, clock};

/// The padding header that core puts before a payload: version, 4-byte length.
const HEADER: [u8; 5] = [1, 0, 0, 0, 0];

struct Owner {
    mailbox_key: MailboxKey,
    write_key: MailboxWriteKey,
    registration: MailboxRegistration,
}

fn owner(version: u64) -> Owner {
    let mailbox_key = MailboxKey::generate_for_tests().expect("mailbox key");
    let write_key = MailboxWriteKey::generate_for_tests().expect("write key");
    let registration = MailboxRegistration::sign(
        &mailbox_key,
        version,
        &write_key.public_key().expect("public key"),
    )
    .expect("record");
    Owner {
        mailbox_key,
        write_key,
        registration,
    }
}

fn network() -> NetworkId {
    NetworkId::new(b"public".to_vec()).expect("network id")
}

fn grant_of(owner: &Owner, version: u64) -> WriteGrant {
    WriteGrant::new(
        network(),
        owner.registration.mailbox_id(),
        &owner.write_key,
        version,
        GrantNode::new(b"node-a").expect("node"),
    )
}

struct NoReading;

impl MemoryProbe for NoReading {
    fn read(&self) -> Option<MemInfo> {
        None
    }
}

/// `key` sealed under a real root key (Argon2id at the test cost) and opened
/// again, as the store of received grants holds and loads it: the one public
/// way to an owned received key besides the grant reader.
fn sealed_and_opened(key: &ReceivedWriteKey, mailbox_id: &MailboxId) -> ReceivedWriteKey {
    let (gate, clock) = (UpgradeGate::new(), ManualMonotonicClock::stopped());
    let environment = UnlockEnvironment {
        password_rule: PasswordRule::Optional,
        memory: &NoReading,
        clock: &clock,
        budget: UnlockBudget::DEFAULT,
        upgrade_gate: &gate,
        kdf_cost: test_cost::policy(),
    };
    let password = Password::for_set("pigeon write grant test").expect("password");
    let root_key = create_password_only(&password, &environment)
        .expect("root key")
        .0;
    let wrapped = key.wrap(&root_key, mailbox_id).expect("seals");
    ReceivedWriteKey::open_sealed(
        &root_key,
        &wrapped,
        mailbox_id,
        &key.public_key().expect("public half"),
    )
    .expect("opens")
}

/// Alice (the owner's device) and Bob (a grantee device) with an established
/// two-way session, as after the first reply.
fn established() -> (Session, Session) {
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let (mut at_alice, mut at_bob, _) = alice.first_exchange(&bob, &published, b"hello");
    let reply = at_bob.encrypt(b"hello back").expect("reply");
    at_alice.decrypt(&reply).expect("alice opens");
    (at_alice, at_bob)
}

#[test]
fn a_grant_in_an_encrypted_message_lets_the_grantee_write_with_the_registered_key() {
    let owner = owner(3);
    let (mut at_alice, mut at_bob) = established();

    let grant = grant_of(&owner, 3);
    let mut payload = SecretPayload::with_capacity(1024).expect("payload");
    payload.extend_from_slice(&HEADER).expect("header");
    payload.extend_from_slice(b"envelope").expect("envelope");
    grant.append_to(&mut payload).expect("grant fits");
    payload.pad_with_zeros_to(1024).expect("padding");
    let ciphertext = payload.encrypt(&mut at_alice).expect("encrypts");

    let plaintext = at_bob.decrypt(&ciphertext).expect("bob decrypts");
    assert_eq!(plaintext.len(), 1024);
    let offset = HEADER.len() + b"envelope".len();
    let (received, consumed) = WriteGrant::parse_prefix(&plaintext[offset..]).expect("parses");
    assert_eq!(consumed, grant.encoded_len());
    assert!(
        plaintext[offset + consumed..].iter().all(|byte| *byte == 0),
        "zero padding follows the record"
    );
    assert_eq!(received.check_registration(&owner.registration), Ok(()));
    assert_eq!(received.network_id(), &network());

    let blob = b"a message for the owner";
    let proof = MailboxWriteProof::sign(received.write_key(), received.mailbox_id(), 1_000, blob)
        .expect("the grantee signs");
    assert_eq!(
        proof.verify(
            owner.registration.write_public_key(),
            &owner.registration.mailbox_id(),
            &BlobDigest::of(blob)
        ),
        Ok(())
    );
}

#[test]
fn a_grant_of_a_rotated_mailbox_no_longer_matches_and_its_key_is_refused() {
    let old = owner(1);
    let (mut at_alice, mut at_bob) = established();
    let mut payload = SecretPayload::with_capacity(512).expect("payload");
    grant_of(&old, 1).append_to(&mut payload).expect("fits");
    let ciphertext = payload.encrypt(&mut at_alice).expect("encrypts");
    let received =
        WriteGrant::parse(&at_bob.decrypt(&ciphertext).expect("decrypts")).expect("parses");

    // The owner blocks the contact: a new write key at version 2, same mailbox key.
    let rotated_key = MailboxWriteKey::generate_for_tests().expect("write key");
    let rotated = MailboxRegistration::sign(
        &old.mailbox_key,
        2,
        &rotated_key.public_key().expect("public key"),
    )
    .expect("record");
    assert_eq!(rotated.mailbox_id(), old.registration.mailbox_id());
    assert_eq!(
        received.check_registration(&rotated),
        Err(WriteGrantError::WrongVersion)
    );
    let blob = b"late write";
    let proof = MailboxWriteProof::sign(received.write_key(), received.mailbox_id(), 5, blob)
        .expect("still signs");
    assert!(
        proof
            .verify(
                rotated.write_public_key(),
                &rotated.mailbox_id(),
                &BlobDigest::of(blob)
            )
            .is_err(),
        "the superseded key is refused"
    );
}

/// The grant as the session delivers it to the grantee.
fn delivered(grant: &WriteGrant) -> ReceivedWriteGrant {
    let (mut at_alice, mut at_bob) = established();
    let mut payload = SecretPayload::with_capacity(512).expect("payload");
    grant.append_to(&mut payload).expect("fits");
    let ciphertext = payload.encrypt(&mut at_alice).expect("encrypts");
    WriteGrant::parse(&at_bob.decrypt(&ciphertext).expect("decrypts")).expect("parses")
}

#[test]
fn a_grant_for_another_mailbox_is_refused_by_the_registration_check() {
    let owner = owner(1);
    let other = self::owner(1);
    let received = delivered(&grant_of(&other, 1));
    assert_eq!(
        received.check_registration(&owner.registration),
        Err(WriteGrantError::WrongMailbox)
    );
}

/// The grantee carries a grant on to another of its devices
/// through a second session: built from typed parts, never from raw bytes, and
/// the third device still writes with the registered key. The key is the one
/// the store opens from its sealed record, and it moves into the grant.
#[test]
fn a_received_grant_carried_on_through_a_second_session_still_writes() {
    let owner = owner(2);
    let received = delivered(&grant_of(&owner, 2));
    let opened = sealed_and_opened(received.write_key(), received.mailbox_id());
    let carried = ReceivedWriteGrant::new(
        received.network_id().clone(),
        *received.mailbox_id(),
        opened,
        received.registration_version(),
        received.node().clone(),
    );
    let (mut at_alice, mut at_bob) = established();
    let mut payload = SecretPayload::with_capacity(512).expect("payload");
    carried.append_to(&mut payload).expect("fits");
    let ciphertext = payload.encrypt(&mut at_alice).expect("encrypts");
    let at_third =
        WriteGrant::parse(&at_bob.decrypt(&ciphertext).expect("decrypts")).expect("parses");
    assert_eq!(at_third.check_registration(&owner.registration), Ok(()));
    let proof = MailboxWriteProof::sign(at_third.write_key(), at_third.mailbox_id(), 1, b"blob")
        .expect("signs");
    assert_eq!(
        proof.verify(
            owner.registration.write_public_key(),
            &owner.registration.mailbox_id(),
            &BlobDigest::of(b"blob")
        ),
        Ok(())
    );
}

#[test]
fn the_first_message_of_a_session_can_carry_a_grant_through_the_binding_exit() {
    let owner = owner(1);
    let alice = Peer::of(SEED_V1, 1);
    let bob = Peer::of(SEED_V2, 2);
    let published = bob.publish(true);
    let mut at_alice = alice.initiate_to(&bob, &published).expect("initiate");

    let pending = at_alice
        .session_binding(&alice.device_key, &alice.list)
        .expect("a session started here binds");
    let grant = grant_of(&owner, 1);
    let mut payload = SecretPayload::with_capacity(512).expect("payload");
    payload
        .extend_from_slice(pending.binding().as_bytes())
        .expect("binding field");
    grant.append_to(&mut payload).expect("grant fits");
    let first = payload.seal_first_message(pending).expect("seals");

    let receiver = ReceiverDevice::new(
        &bob.identity,
        &bob.keys,
        bob.device_key.public_key().expect("public key"),
        &published.private,
        &bob.seen,
    )
    .expect("own keys");
    let held: Vec<Session> = Vec::new();
    let unbound = UnboundFirstMessage::open(receiver, &alice.held_sender(), &held, &first, clock())
        .expect("opens");
    let (field, rest) = unbound.untrusted_plaintext().split_at(64);
    SessionBinding::from_bytes(field).expect("a binding");
    let carried = WriteGrant::parse(rest).expect("parses");
    assert_eq!(carried.check_registration(&owner.registration), Ok(()));
}
