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

use crate::support::{ALICE_SEED, BOB_SEED, peer};
use pigeon_core::envelope::Envelope;
use pigeon_crypto::prekeys::PublicBundle;

const PREKEY_MESSAGE_TAG: u8 = 3;
const PREKEY_MESSAGE_REGISTRATION_ID_FIELD: u64 = 5;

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
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let alice_id = alice.account.registration_id().get();
    let first_message = alice.first_message_to(&bob, b"hello");

    let first_bundle = alice.bundle.public_bundle(None).unwrap();
    let second_bundle = alice.bundle.public_bundle(None).unwrap();

    assert_eq!(registration_id_of_bundle(&first_bundle), alice_id);
    assert_eq!(registration_id_of_bundle(&second_bundle), alice_id);
    assert_eq!(registration_id_of_first_message(&first_message), alice_id);
}

#[test]
fn every_session_a_device_starts_announces_its_own_registration_id() {
    let alice = peer(ALICE_SEED, false);
    let alice_id = alice.account.registration_id().get();

    for seed_of_recipient in [BOB_SEED, BOB_SEED] {
        let recipient = peer(seed_of_recipient, true);
        let first_message = alice.first_message_to(&recipient, b"hello");
        assert_eq!(registration_id_of_first_message(&first_message), alice_id);
    }
}

#[test]
fn the_bundles_of_another_device_carry_that_devices_registration_id() {
    let alice = peer(ALICE_SEED, false);
    let bob = peer(BOB_SEED, false);
    let bundle = bob.bundle.public_bundle(None).unwrap();

    assert_eq!(
        registration_id_of_bundle(&bundle),
        bob.account.registration_id().get()
    );
    assert_ne!(
        alice.account.registration_id().get(),
        bob.account.registration_id().get(),
        "two devices draw two registration ids (one in 16380 chance of a clash)"
    );
}
