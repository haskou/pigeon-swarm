// SPDX-License-Identifier: AGPL-3.0-only
//! Spec §3.2: a device draws its `registration_id` once; every bundle it
//! publishes and every session it starts carries that same value.
//!
//! Real libsignal bundles and sessions. The id is read back from the bytes
//! the domain layer produced (the bundle's documented layout and the
//! session-starting message of libsignal), not from the value passed in.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pigeon_core::{
    account::Account, contact::ContactCard, envelope::Envelope, inbox::Inbox,
    outbound::OutboundConversation,
};
use pigeon_crypto::{clock::Clock, prekeys::PublicBundle, registration_id::RegistrationId};
use pigeon_proto::mailbox::MailboxId;

const ALICE_SEED: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz01";
const BOB_SEED: &[u8; 64] = b"9876543210zyxwvutsrqponmlkjihgfedcba9876543210zyxwvutsrqponmlkji";

/// Alice's registration id; Bob's differs so a mix-up between devices shows.
const ALICE_REGISTRATION_ID: u32 = 4242;
const BOB_REGISTRATION_ID: u32 = 9001;

/// Tag byte of a session-starting message (`pigeon-crypto` framing).
const PREKEY_MESSAGE_TAG: u8 = 3;
/// Field number of `registration_id` in libsignal's `PreKeySignalMessage`.
const PREKEY_MESSAGE_REGISTRATION_ID_FIELD: u64 = 5;

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_700_000_000)
    }
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(TestClock)
}

fn account(seed: &[u8; 64], registration_id: u32) -> Account {
    Account::from_seed_bytes(seed, RegistrationId::new(registration_id).unwrap()).unwrap()
}

fn card_of(bundle: PublicBundle) -> ContactCard {
    ContactCard::new(
        "/ip4/10.0.0.2/tcp/4001/p2p/12D3KooWExample".to_owned(),
        MailboxId::new([7; 32]),
        bundle,
    )
    .unwrap()
}

/// The registration id in the documented bundle layout:
/// `version(1) | registration_id(4, big endian) | ...`.
fn registration_id_of_bundle(bundle: &PublicBundle) -> u32 {
    let bytes = bundle.to_bytes().unwrap();
    u32::from_be_bytes(bytes[1..5].try_into().unwrap())
}

fn read_varint(bytes: &[u8], at: &mut usize) -> u64 {
    let mut value = 0_u64;
    for shift in (0..64).step_by(7) {
        let byte = bytes[*at];
        *at += 1;
        value |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            break;
        }
    }
    value
}

/// The registration id inside the session-starting message of `blob`: the
/// protobuf field 5 of libsignal's `PreKeySignalMessage`, after the framing
/// tag and libsignal's version byte.
fn registration_id_of_first_message(blob: &[u8]) -> u32 {
    let envelope = Envelope::decode(blob).unwrap();
    let (tag, message) = envelope.ciphertext.split_first().unwrap();
    assert_eq!(*tag, PREKEY_MESSAGE_TAG, "a first message starts a session");
    let fields = &message[1..];
    let mut at = 0;
    while at < fields.len() {
        let key = read_varint(fields, &mut at);
        match key & 0b111 {
            0 => {
                let value = read_varint(fields, &mut at);
                if key >> 3 == PREKEY_MESSAGE_REGISTRATION_ID_FIELD {
                    return u32::try_from(value).unwrap();
                }
            }
            2 => {
                let length = usize::try_from(read_varint(fields, &mut at)).unwrap();
                at += length;
            }
            other => panic!("unexpected protobuf wire type {other}"),
        }
    }
    panic!("the session-starting message has no registration id");
}

#[test]
fn two_bundles_and_a_session_of_one_device_carry_the_same_registration_id() {
    let alice = account(ALICE_SEED, ALICE_REGISTRATION_ID);
    let bob = account(BOB_SEED, BOB_REGISTRATION_ID);
    let (_first_inbox, first_bundle) = Inbox::publish(&alice, clock()).unwrap();
    let (_second_inbox, second_bundle) = Inbox::publish(&alice, clock()).unwrap();
    let (_bob_inbox, bob_bundle) = Inbox::publish(&bob, clock()).unwrap();
    let mut conversation =
        OutboundConversation::start(&alice, &card_of(bob_bundle), clock()).unwrap();
    let first_message = conversation.seal(b"hello").unwrap();

    assert_eq!(
        registration_id_of_bundle(&first_bundle),
        ALICE_REGISTRATION_ID
    );
    assert_eq!(
        registration_id_of_bundle(&second_bundle),
        ALICE_REGISTRATION_ID
    );
    assert_eq!(
        registration_id_of_first_message(&first_message),
        ALICE_REGISTRATION_ID
    );
}

#[test]
fn every_session_a_device_starts_announces_its_own_registration_id() {
    let alice = account(ALICE_SEED, ALICE_REGISTRATION_ID);
    let bob = account(BOB_SEED, BOB_REGISTRATION_ID);
    let (_bob_inbox, bob_bundle) = Inbox::publish(&bob, clock()).unwrap();
    let (_other_inbox, other_bundle) = Inbox::publish(&bob, clock()).unwrap();

    for bundle in [bob_bundle, other_bundle] {
        let mut conversation =
            OutboundConversation::start(&alice, &card_of(bundle), clock()).unwrap();
        let first_message = conversation.seal(b"hello").unwrap();
        assert_eq!(
            registration_id_of_first_message(&first_message),
            ALICE_REGISTRATION_ID
        );
    }
}

#[test]
fn the_bundles_of_another_device_carry_that_devices_registration_id() {
    let bob = account(BOB_SEED, BOB_REGISTRATION_ID);
    let (_inbox, bundle) = Inbox::publish(&bob, clock()).unwrap();

    assert_eq!(registration_id_of_bundle(&bundle), BOB_REGISTRATION_ID);
    assert_ne!(BOB_REGISTRATION_ID, ALICE_REGISTRATION_ID);
}
