// SPDX-License-Identifier: AGPL-3.0-only
//! The payload writer and the strict reader (ADR 0025 sections 2.8.2 and
//! 2.8.3 N3), on payloads that a real provisioning session carried.

use pigeon_core::account::seed_account_keys;
use pigeon_crypto::{
    error::SeedError,
    mothers,
    session::linking::plaintext::MAX_PROVISIONING_FRAME_BYTES,
    write_grant::{ReceivedWriteGrant, WriteGrantError},
};

use super::*;
use crate::linking::grants::OutgoingGrant;
use crate::linking::test_support::{
    Existing, NewDevice, grant, manual_clock, parse_bound, payload_of, provision,
    provision_with_correspondents,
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
    assert_eq!(
        payload.len(),
        PAYLOAD_HEADER_BYTES + 3 * entry + CORRESPONDENT_COUNT_BYTES
    );
    (payload, entry, nonce)
}

/// No account, to compare a carried set with.
const NO_ACCOUNTS: &[[u8; 32]] = &[];

/// The account that sent the payloads of these tests: the one of the sample
/// existing device, the account of its seed's two keys that N2 verifies.
fn sender() -> AccountId {
    let seed = Seed::from_provisioning(crate::linking::test_support::SEED).expect("seed");
    *seed_account_keys(&seed).expect("keys").account_id()
}

/// The strict reader on `payload`, as the new device runs it for the sample
/// existing device.
fn parse(payload: &[u8]) -> Result<ProvisioningPayload<'_>, PayloadError> {
    parse_payload(payload, &sender())
}

/// `payload` with its accepted correspondents section replaced by `section`
/// (the sample payloads end with an empty one).
fn with_section(payload: &[u8], section: &[u8]) -> Vec<u8> {
    let end = payload.len() - CORRESPONDENT_COUNT_BYTES;
    let mut changed = payload[..end].to_vec();
    changed.extend_from_slice(section);
    changed
}

/// A section that counts `accounts.len()` and lists them, in the given order.
fn section_of(accounts: &[[u8; 32]]) -> Vec<u8> {
    let count = u16::try_from(accounts.len()).expect("a count");
    let mut section = count.to_be_bytes().to_vec();
    for account in accounts {
        section.extend_from_slice(account);
    }
    section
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
    let parsed = parse(&payload).expect("strict reader");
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
    let parsed = parse(&payload).expect("strict reader");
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
    let parsed = parse(&payload).expect("the layout is still fine");
    assert!(matches!(
        parsed.seed(),
        Err(SeedError::InvalidCharacter { .. })
    ));
}

#[test]
fn an_unknown_version_is_refused() {
    let (mut payload, _entry, _nonce) = sample();
    payload[0] = 2;
    assert_eq!(parse(&payload).err(), Some(PayloadError::UnknownVersion));
}

#[test]
fn an_empty_payload_and_a_payload_cut_short_are_refused() {
    let (payload, _entry, _nonce) = sample();
    assert_eq!(parse(&[]).err(), Some(PayloadError::Truncated));
    // Cut inside the fixed header, or between the header and the first entry.
    for cut in [
        1,
        SEED_LEN,
        PAYLOAD_HEADER_BYTES - 1,
        PAYLOAD_HEADER_BYTES + 5,
    ] {
        assert_eq!(
            parse(&payload[..cut]).err(),
            Some(PayloadError::Truncated),
            "cut at {cut} of {}",
            payload.len()
        );
    }
}

#[test]
fn a_grant_record_cut_short_is_refused_by_the_grant_reader() {
    let (payload, _entry, _nonce) = sample();
    // The two bytes of the empty correspondent count and one byte of the last
    // grant record.
    assert_eq!(
        parse(&payload[..payload.len() - CORRESPONDENT_COUNT_BYTES - 1]).err(),
        Some(PayloadError::Grant(WriteGrantError::Truncated))
    );
}

#[test]
fn a_byte_after_the_carried_set_refuses_the_payload() {
    let (mut payload, _entry, _nonce) = sample();
    payload.push(0);
    assert_eq!(parse(&payload).err(), Some(PayloadError::TrailingBytes));
}

#[test]
fn a_count_above_the_total_is_refused() {
    let (mut payload, _entry, _nonce) = sample();
    let total_offset = count_offset() - 4;
    payload[total_offset..total_offset + 4].copy_from_slice(&2_u32.to_be_bytes());
    assert_eq!(parse(&payload).err(), Some(PayloadError::CountAboveTotal));
}

#[test]
fn a_count_above_the_entries_present_is_refused() {
    let (mut payload, _entry, _nonce) = sample();
    let total_offset = count_offset() - 4;
    payload[total_offset..total_offset + 4].copy_from_slice(&9_u32.to_be_bytes());
    payload[count_offset()..count_offset() + 2].copy_from_slice(&4_u16.to_be_bytes());
    assert_eq!(parse(&payload).err(), Some(PayloadError::Truncated));
}

#[test]
fn entries_out_of_order_are_refused() {
    let (payload, entry, _nonce) = sample();
    let (first, second) = (entry_start(entry, 0), entry_start(entry, 1));
    let mut swapped = payload.clone();
    swapped[first..first + entry].copy_from_slice(&payload[second..second + entry]);
    swapped[second..second + entry].copy_from_slice(&payload[first..first + entry]);
    assert_eq!(parse(&swapped).err(), Some(PayloadError::NotAscending));
}

#[test]
fn a_repeated_entry_is_refused() {
    let (payload, entry, _nonce) = sample();
    let (first, second) = (entry_start(entry, 0), entry_start(entry, 1));
    let mut repeated = payload.clone();
    repeated[second..second + entry].copy_from_slice(&payload[first..first + entry]);
    assert_eq!(parse(&repeated).err(), Some(PayloadError::NotAscending));
}

#[test]
fn a_grant_record_that_is_not_canonical_is_refused() {
    let (mut payload, entry, _nonce) = sample();
    let version_byte = entry_start(entry, 1) + GRANT_SENDER_BYTES;
    payload[version_byte] = 9;
    assert_eq!(
        parse(&payload).err(),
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

/// The libsignal address name of the vector 2 device key under the account of
/// test mother A (the vector 1 seed): the known answer of the session
/// derivation (`pigeon-crypto` `address.rs`, V17: `VECTOR_1_ACCOUNT_HEX`, the
/// oracle row `vector1.account_id` of `account_id_v2.txt`, and
/// `DEVICE_ADDRESS_KAT`), whose device part was computed independently with
/// `shasum -a 256` and `openssl dgst -sha256` over `pigeon.device-address.v1`
/// and the 33 key bytes.
const VECTOR_DEVICE_ADDRESS: &str = "6db3fbae3505b94f3bdf3b918903b22553dc7a04de2e8daa9273a18de667aaef.3b311b944c19a945c895cc2771a323e926e9e53b64c6b6f7dba87aaf3438679c";

/// The account of test mother A: its two keys, as `AccountKeys` gives them.
fn vector_account() -> AccountId {
    *mothers::account_keys_a().expect("keys").account_id()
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

/// The reader on a payload the writer made with `accounts`, through a real
/// provisioning session.
fn read_back_after_sealing(accounts: Vec<[u8; 32]>) -> Vec<[u8; 32]> {
    let clock = manual_clock();
    let existing = Existing::new(clock.as_ref());
    let new = NewDevice::new(clock.as_ref(), 0);
    let grants = (1..=3).map(|sender| grant(sender, ENTRY_NETWORK)).collect();
    let (_sealed, bound) = provision_with_correspondents(
        &existing,
        &new,
        &[9; LINKING_NONCE_BYTES],
        (grants, accounts),
        &clock,
    );
    parse_bound(&bound)
        .expect("strict reader")
        .correspondents()
        .to_vec()
}

#[test]
fn a_carried_set_round_trips_in_ascending_order() {
    let (low, middle, high) = ([0x10; 32], [0x40; 32], [0xF0; 32]);
    // Given out of order: the plan sorts, so the reader sees ascending bytes.
    assert_eq!(
        read_back_after_sealing(vec![high, low, middle]),
        vec![low, middle, high]
    );
}

#[test]
fn an_empty_carried_set_is_valid() {
    let (payload, _entry, _nonce) = sample();
    assert_eq!(
        parse(&payload).expect("strict reader").correspondents(),
        NO_ACCOUNTS
    );
    assert_eq!(read_back_after_sealing(Vec::new()), Vec::<[u8; 32]>::new());
}

#[test]
fn a_carried_set_out_of_order_refuses_the_payload() {
    let (payload, _entry, _nonce) = sample();
    let refused = with_section(&payload, &section_of(&[[0x40; 32], [0x10; 32]]));
    assert_eq!(
        parse(&refused).err(),
        Some(PayloadError::CorrespondentsNotAscending)
    );
}

#[test]
fn a_carried_set_with_a_repeated_account_refuses_the_payload() {
    let (payload, _entry, _nonce) = sample();
    let refused = with_section(&payload, &section_of(&[[0x10; 32], [0x10; 32]]));
    assert_eq!(
        parse(&refused).err(),
        Some(PayloadError::CorrespondentsNotAscending)
    );
}

#[test]
fn a_carried_set_naming_the_sender_account_refuses_the_payload() {
    let (payload, _entry, _nonce) = sample();
    let own = *sender().as_bytes();
    // Alone, and between the lowest and the highest account: the entries around
    // it are in order, so only the sender rule can refuse the set.
    let around = [[0x00; 32], own, [0xFF; 32]];
    assert!(around.is_sorted_by(|left, right| left < right));
    for set in [vec![own], around.to_vec()] {
        let refused = with_section(&payload, &section_of(&set));
        assert_eq!(
            parse(&refused).err(),
            Some(PayloadError::CorrespondentIsSender)
        );
    }
}

#[test]
fn a_carried_set_count_above_the_bound_refuses_the_payload_before_reading_entries() {
    let (payload, _entry, _nonce) = sample();
    // One above the bound, and no entry bytes at all: the bound answers, not
    // the length of the rest.
    let over = u16::try_from(MAX_CARRIED_CORRESPONDENTS + 1).expect("a count");
    for count in [over, u16::MAX] {
        let refused = with_section(&payload, &count.to_be_bytes());
        assert_eq!(
            parse(&refused).err(),
            Some(PayloadError::TooManyCorrespondents)
        );
    }
}

#[test]
fn a_carried_set_count_past_the_payload_end_is_truncated() {
    let (payload, _entry, _nonce) = sample();
    // Two entries counted, one present.
    let mut short = section_of(&[[0x10; 32]]);
    short[..2].copy_from_slice(&2_u16.to_be_bytes());
    assert_eq!(
        parse(&with_section(&payload, &short)).err(),
        Some(PayloadError::Truncated)
    );
    // The largest allowed count with nothing after it.
    let largest = u16::try_from(MAX_CARRIED_CORRESPONDENTS).expect("a count");
    assert_eq!(
        parse(&with_section(&payload, &largest.to_be_bytes())).err(),
        Some(PayloadError::Truncated)
    );
    // No count at all.
    assert_eq!(
        parse(&payload[..payload.len() - CORRESPONDENT_COUNT_BYTES]).err(),
        Some(PayloadError::Truncated)
    );
}

#[test]
fn the_carried_set_bound_is_derived_from_the_256_kib_bucket() {
    assert_eq!(
        MAX_CARRIED_CORRESPONDENTS,
        (MAX_PROVISIONING_FRAME_BYTES
            - pigeon_core::frame::FRAME_OVERHEAD_BYTES
            - PAYLOAD_HEADER_BYTES
            - CORRESPONDENT_COUNT_BYTES)
            / ACCOUNT_ID_LEN
    );
    // The bound is tight for a frame with two empty records: the largest count
    // fits the bucket and one more does not.
    let frame = |count: usize| {
        pigeon_core::frame::FRAME_OVERHEAD_BYTES
            + PAYLOAD_HEADER_BYTES
            + CORRESPONDENT_COUNT_BYTES
            + count * ACCOUNT_ID_LEN
    };
    assert!(frame(MAX_CARRIED_CORRESPONDENTS) <= MAX_PROVISIONING_FRAME_BYTES);
    assert!(frame(MAX_CARRIED_CORRESPONDENTS + 1) > MAX_PROVISIONING_FRAME_BYTES);
}
