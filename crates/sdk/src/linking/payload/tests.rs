// SPDX-License-Identifier: AGPL-3.0-only
//! The payload writer and the strict reader (ADR 0025 sections 2.8.2 and
//! 2.8.3 N3), on payloads that a real provisioning session carried.

use pigeon_crypto::{
    error::SeedError,
    identity::IdentityPublicKey,
    write_grant::{ReceivedWriteGrant, WriteGrantError},
};

use super::*;
use crate::linking::grants::OutgoingGrant;
use crate::linking::test_support::{
    Existing, NewDevice, grant, manual_clock, payload_of, provision,
};

/// The three grants of the sample payload: same network-id length, so every
/// entry has the same size, in three senders.
const ENTRY_NETWORK: &[u8] = b"public";

/// The payload bytes a new device reads after a real provisioning with three
/// grants, and the length of one entry.
fn sample() -> (Vec<u8>, usize, [u8; LINKING_NONCE_BYTES]) {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    let nonce = [9_u8; LINKING_NONCE_BYTES];
    let grants = (1..=3).map(|sender| grant(sender, ENTRY_NETWORK)).collect();
    let (_sealed, bound) = provision(&existing, &new, &nonce, grants, &clock);
    let payload = payload_of(bound.frame()).to_vec();
    let entry = GRANT_SENDER_BYTES + 1 + 1 + ENTRY_NETWORK.len() + 32 + 32 + 8;
    assert_eq!(payload.len(), PAYLOAD_HEADER_BYTES + 3 * entry);
    (payload, entry, nonce)
}

fn count_offset() -> usize {
    1 + SEED_LEN + LINKING_NONCE_BYTES + 4
}

fn entry_start(entry_length: usize, index: usize) -> usize {
    PAYLOAD_HEADER_BYTES + index * entry_length
}

#[test]
fn the_reader_returns_what_the_writer_wrote() {
    let (payload, _entry, nonce) = sample();
    let parsed = parse_payload(&payload).expect("strict reader");
    assert_eq!(parsed.nonce(), &nonce);
    assert_eq!(parsed.total_grant_count(), 3);
    let senders: Vec<u8> = parsed
        .grants()
        .iter()
        .map(|carried| carried.sender().account_id()[0])
        .collect();
    assert_eq!(senders, vec![1, 2, 3]);
    assert!(parsed.grants().iter().all(|carried| {
        carried.grant().network_id().as_bytes() == ENTRY_NETWORK
            && carried.grant().registration_version() == 1
    }));
}

#[test]
fn the_seed_is_read_in_place_from_the_plaintext() {
    let (payload, _entry, _nonce) = sample();
    let parsed = parse_payload(&payload).expect("strict reader");
    assert_eq!(parsed.seed.as_ptr(), payload[1..].as_ptr());
    assert_eq!(parsed.seed.len(), SEED_LEN);
    let seed = parsed.seed().expect("canonical seed");
    let reference = Seed::from_provisioning(crate::linking::test_support::SEED).expect("seed");
    assert_eq!(
        seed.identity()
            .expect("identity")
            .public_key()
            .expect("key"),
        reference
            .identity()
            .expect("identity")
            .public_key()
            .expect("key")
    );
}

#[test]
fn a_seed_with_a_character_outside_the_alphabet_is_refused_by_the_seed_reader() {
    let (mut payload, _entry, _nonce) = sample();
    payload[1] = b'A';
    let parsed = parse_payload(&payload).expect("the layout is still fine");
    assert!(matches!(
        parsed.seed(),
        Err(SeedError::InvalidCharacter { .. })
    ));
}

#[test]
fn an_unknown_version_is_refused() {
    let (mut payload, _entry, _nonce) = sample();
    payload[0] = 2;
    assert_eq!(
        parse_payload(&payload).err(),
        Some(PayloadError::UnknownVersion)
    );
}

#[test]
fn an_empty_payload_and_a_payload_cut_short_are_refused() {
    let (payload, _entry, _nonce) = sample();
    assert_eq!(parse_payload(&[]).err(), Some(PayloadError::Truncated));
    // Cut inside the fixed header, or between the header and the first entry.
    for cut in [
        1,
        SEED_LEN,
        PAYLOAD_HEADER_BYTES - 1,
        PAYLOAD_HEADER_BYTES + 5,
    ] {
        assert_eq!(
            parse_payload(&payload[..cut]).err(),
            Some(PayloadError::Truncated),
            "cut at {cut} of {}",
            payload.len()
        );
    }
}

#[test]
fn a_grant_record_cut_short_is_refused_by_the_grant_reader() {
    let (payload, _entry, _nonce) = sample();
    assert_eq!(
        parse_payload(&payload[..payload.len() - 1]).err(),
        Some(PayloadError::Grant(WriteGrantError::Truncated))
    );
}

#[test]
fn a_byte_after_the_last_entry_is_refused() {
    let (mut payload, _entry, _nonce) = sample();
    payload.push(0);
    assert_eq!(
        parse_payload(&payload).err(),
        Some(PayloadError::TrailingBytes)
    );
}

#[test]
fn a_count_above_the_total_is_refused() {
    let (mut payload, _entry, _nonce) = sample();
    let total_offset = count_offset() - 4;
    payload[total_offset..total_offset + 4].copy_from_slice(&2_u32.to_be_bytes());
    assert_eq!(
        parse_payload(&payload).err(),
        Some(PayloadError::CountAboveTotal)
    );
}

#[test]
fn a_count_above_the_entries_present_is_refused() {
    let (mut payload, _entry, _nonce) = sample();
    let total_offset = count_offset() - 4;
    payload[total_offset..total_offset + 4].copy_from_slice(&9_u32.to_be_bytes());
    payload[count_offset()..count_offset() + 2].copy_from_slice(&4_u16.to_be_bytes());
    assert_eq!(parse_payload(&payload).err(), Some(PayloadError::Truncated));
}

#[test]
fn entries_out_of_order_are_refused() {
    let (payload, entry, _nonce) = sample();
    let (first, second) = (entry_start(entry, 0), entry_start(entry, 1));
    let mut swapped = payload.clone();
    swapped[first..first + entry].copy_from_slice(&payload[second..second + entry]);
    swapped[second..second + entry].copy_from_slice(&payload[first..first + entry]);
    assert_eq!(
        parse_payload(&swapped).err(),
        Some(PayloadError::NotAscending)
    );
}

#[test]
fn a_repeated_entry_is_refused() {
    let (payload, entry, _nonce) = sample();
    let (first, second) = (entry_start(entry, 0), entry_start(entry, 1));
    let mut repeated = payload.clone();
    repeated[second..second + entry].copy_from_slice(&payload[first..first + entry]);
    assert_eq!(
        parse_payload(&repeated).err(),
        Some(PayloadError::NotAscending)
    );
}

#[test]
fn a_grant_record_that_is_not_canonical_is_refused() {
    let (mut payload, entry, _nonce) = sample();
    let version_byte = entry_start(entry, 1) + GRANT_SENDER_BYTES;
    payload[version_byte] = 9;
    assert_eq!(
        parse_payload(&payload).err(),
        Some(PayloadError::Grant(WriteGrantError::UnsupportedVersion))
    );
}

#[test]
fn the_seed_length_is_the_one_the_seed_reader_requires() {
    assert!(Seed::from_provisioning(&[b'a'; SEED_LEN]).is_ok());
    assert_eq!(
        Seed::from_provisioning(&[b'a'; SEED_LEN - 1]).err(),
        Some(SeedError::WrongLength)
    );
}

#[test]
fn a_sender_address_is_read_only_in_its_canonical_text() {
    let account = "ab".repeat(32);
    let device = "01".repeat(32);
    let sender = GrantSender::parse_address(&format!("{account}.{device}")).expect("canonical");
    assert_eq!(sender.account_id(), &[0xAB; 32]);
    assert_eq!(sender.device_key_hash(), &[0x01; 32]);
    for bad in [
        format!("{}.{device}", account.to_uppercase()),
        format!("{account}{device}"),
        format!("{account}.{}", &device[2..]),
        format!("{account}.{device}.{device}"),
        format!("{account}.{}g", &device[..63]),
        String::new(),
    ] {
        assert_eq!(
            GrantSender::parse_address(&bad),
            Err(SenderAddressError),
            "{bad}"
        );
    }
}

#[test]
fn a_sender_address_is_written_in_the_canonical_text_it_is_read_from() {
    let text = format!("{}.{}", "0a".repeat(32), "f1".repeat(32));
    let sender = GrantSender::parse_address(&text).expect("canonical");
    assert_eq!(sender.to_address(), text);
    let other = GrantSender::from_parts([0x00; 32], [0xFF; 32]);
    assert_eq!(
        other.to_address(),
        format!("{}.{}", "00".repeat(32), "ff".repeat(32))
    );
}

/// ADR 0001 section 2.4 vector 1 public key: the account of the known answer.
const VECTOR_1_PUBLIC_KEY: [u8; 33] = [
    0x05, 0x1d, 0x68, 0x5f, 0xce, 0xea, 0x58, 0xd3, 0xca, 0x53, 0xd9, 0x4d, 0x3f, 0xb8, 0x9e, 0x45,
    0xf4, 0x97, 0x03, 0x12, 0x3e, 0x21, 0x25, 0x1e, 0x7a, 0x04, 0x9c, 0x61, 0xf2, 0xd9, 0x54, 0x76,
    0x62,
];

/// ADR 0001 section 2.4 vector 2 public key, used as a device key.
const VECTOR_2_PUBLIC_KEY: [u8; 33] = [
    0x05, 0xf8, 0x93, 0xc8, 0x50, 0x03, 0x96, 0x83, 0x18, 0x7d, 0xcd, 0x3b, 0x07, 0x69, 0x3a, 0xb5,
    0x8a, 0x15, 0x7a, 0x53, 0x78, 0x57, 0xba, 0xca, 0xb5, 0xfc, 0x38, 0xb2, 0xbe, 0xb4, 0xeb, 0x1f,
    0x6d,
];

/// The libsignal address name of the vector 2 device key under the vector 1
/// account: the known answer of the session derivation
/// (`pigeon-crypto` `address.rs`, `DEVICE_ADDRESS_KAT`), whose device part was
/// computed independently with `shasum -a 256` and `openssl dgst -sha256` over
/// `pigeon.device-address.v1` and the 33 key bytes.
const VECTOR_DEVICE_ADDRESS: &str = "a0343cf19f1838335aa15e6f1830ff97c30c56bdfa0f86024c1c05508b497c0c.3b311b944c19a945c895cc2771a323e926e9e53b64c6b6f7dba87aaf3438679c";

fn vector_account() -> AccountId {
    AccountId::of(&IdentityPublicKey::from_serialized(&VECTOR_1_PUBLIC_KEY).expect("canonical"))
}

#[test]
fn a_grant_sender_of_a_device_key_is_the_known_answer_of_its_device_address() {
    let device_key = DeviceAuthPublicKey::from_serialized(&VECTOR_2_PUBLIC_KEY).expect("canonical");
    let sender = GrantSender::of_device(&vector_account(), &device_key);
    assert_eq!(
        sender,
        GrantSender::parse_address(VECTOR_DEVICE_ADDRESS).expect("canonical text")
    );
    assert_eq!(sender.account_id(), vector_account().as_bytes());
    assert_eq!(sender.device_key_hash(), &device_key.device_address_hash());
}

#[test]
fn two_device_keys_of_one_account_are_two_grant_senders() {
    let first = DeviceAuthPublicKey::from_serialized(&VECTOR_2_PUBLIC_KEY).expect("canonical");
    let second = DeviceAuthPublicKey::from_serialized(&VECTOR_1_PUBLIC_KEY).expect("canonical");
    let first_sender = GrantSender::of_device(&vector_account(), &first);
    let second_sender = GrantSender::of_device(&vector_account(), &second);
    assert_eq!(first_sender.account_id(), second_sender.account_id());
    assert_ne!(
        first_sender.device_key_hash(),
        second_sender.device_key_hash()
    );
}

/// A carried grant owns its private write key through a `WriteGrant`, which
/// wipes on drop (review SL-PS024 F6). Naming both fields with no `..` makes a
/// field added later fail to compile until it is classified.
#[test]
fn a_carried_grant_holds_its_secret_in_a_wiped_grant() {
    fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    const _: fn(CarriedGrant) = |carried| {
        let CarriedGrant {
            sender: _,
            grant: _,
        } = carried;
    };
    // The two kinds of a writer entry, each exhaustively classified.
    const _: fn(CarriedGrant) -> OutgoingGrant = |carried| carried.grant;
    const _: fn(OutgoingGrant) = |grant| {
        let (OutgoingGrant::Own(_) | OutgoingGrant::Received(_)) = grant;
    };
    const _: fn(WriteGrant) -> OutgoingGrant = OutgoingGrant::Own;
    const _: fn(ReceivedWriteGrant) -> OutgoingGrant = OutgoingGrant::Received;
    // A reader entry holds the received kind and nothing else.
    const _: fn(ReceivedCarriedGrant) = |carried| {
        let ReceivedCarriedGrant {
            sender: _,
            grant: _,
        } = carried;
    };
    const _: fn(ReceivedCarriedGrant) -> ReceivedWriteGrant = |carried| carried.grant;
    assert_zeroize_on_drop::<WriteGrant>();
    assert_zeroize_on_drop::<ReceivedWriteGrant>();
}
