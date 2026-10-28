// SPDX-License-Identifier: AGPL-3.0-only
//! The payload writer and the strict reader (ADR 0025 sections 2.8.2 and
//! 2.8.3 N3), on payloads that a real provisioning session carried.

use pigeon_crypto::{error::SeedError, write_grant::WriteGrantError};

use super::*;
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
    let grants = (1..=3)
        .map(|sender| grant(sender, ENTRY_NETWORK, clock.as_ref()))
        .collect();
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
    const _: fn(CarriedGrant) -> WriteGrant = |carried| carried.grant;
    assert_zeroize_on_drop::<WriteGrant>();
}
