// SPDX-License-Identifier: AGPL-3.0-only
//! The strict reader of the payload (ADR 0025 sections 2.8.2 and 2.8.3 N3) on
//! hand-built bytes. The writer is in `pigeon-sdk`, where its bytes are read
//! back through a real provisioning session.

use pigeon_crypto::{
    error::SeedError, mothers, session::linking::plaintext::MAX_PROVISIONING_FRAME_BYTES,
};
use zeroize::ZeroizeOnDrop;

use super::*;
use crate::{frame::FRAME_OVERHEAD_BYTES, linking::test_records::record};

/// The network of the entries: one length, so every entry has the same size.
const ENTRY_NETWORK: &[u8] = b"public";

/// One entry: the sender, then version, length, network, mailbox, key and
/// registration version, node length and node of the grant record.
const ENTRY_BYTES: usize = 64 + 1 + 1 + 6 + 32 + 32 + 8 + 1 + 6;

const NONCE: [u8; LINKING_NONCE_BYTES] = [9; LINKING_NONCE_BYTES];

/// The entry of the sender `byte`, as the wire has it.
fn entry(byte: u8) -> Vec<u8> {
    let mut bytes = vec![byte; 32];
    bytes.extend_from_slice(&[byte ^ 0xFF; 32]);
    bytes.extend_from_slice(&record(ENTRY_NETWORK));
    assert_eq!(bytes.len(), ENTRY_BYTES);
    bytes
}

/// A payload of three grants from the senders 1 to 3 and no correspondent.
fn sample() -> Vec<u8> {
    let mut payload = vec![1];
    payload.extend_from_slice(mothers::provisioning_a());
    payload.extend_from_slice(&NONCE);
    payload.extend_from_slice(&3_u32.to_be_bytes());
    payload.extend_from_slice(&3_u16.to_be_bytes());
    for sender in 1..=3 {
        payload.extend_from_slice(&entry(sender));
    }
    payload.extend_from_slice(&0_u16.to_be_bytes());
    payload
}

/// The account that sent the payloads of these tests.
fn sender() -> AccountId {
    *mothers::account_keys_a().expect("keys").account_id()
}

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

fn entry_start(index: usize) -> usize {
    PAYLOAD_HEADER_BYTES + index * ENTRY_BYTES
}

#[test]
fn the_layout_has_the_lengths_of_the_table() {
    assert_eq!(PAYLOAD_HEADER_BYTES, 87);
    assert_eq!(EMPTY_PAYLOAD_BYTES, 89);
    assert_eq!(GRANT_SENDER_BYTES, 64);
    assert_eq!(MAX_CARRIED_CORRESPONDENTS, 8_058);
}

#[test]
fn every_field_of_a_payload_is_read() {
    let payload = with_section(&sample(), &section_of(&[[0x10; 32], [0x40; 32]]));
    let mut parsed = parse(&payload).expect("strict reader");
    assert_eq!(parsed.nonce(), &NONCE);
    assert_eq!(parsed.total_grant_count(), 3);
    let senders: Vec<CarriedSender> = parsed
        .grants()
        .iter()
        .map(|carried| *carried.sender())
        .collect();
    assert_eq!(
        senders,
        [1_u8, 2, 3].map(|byte| CarriedSender::from_parts([byte; 32], [byte ^ 0xFF; 32]))
    );
    assert_eq!(senders[0].account_id(), &[1; 32]);
    assert_eq!(senders[0].device_key_hash(), &[0xFE; 32]);
    assert!(parsed.grants().iter().all(|carried| {
        carried.grant().network_id().as_bytes() == ENTRY_NETWORK
            && carried.grant().registration_version() == 1
    }));
    assert_eq!(parsed.correspondents(), [[0x10; 32], [0x40; 32]]);
    assert_eq!(*parsed.take_correspondents(), [[0x10; 32], [0x40; 32]]);
    assert_eq!(parsed.correspondents().len(), 0);
    assert_eq!(parsed.into_grants().len(), 3);
}

#[test]
fn the_total_may_be_above_the_grants_of_this_message() {
    let mut payload = sample();
    payload[count_offset() - 4..count_offset()].copy_from_slice(&0x0102_0304_u32.to_be_bytes());
    let parsed = parse(&payload).expect("strict reader");
    assert_eq!(parsed.total_grant_count(), 0x0102_0304);
}

#[test]
fn the_seed_is_lent_from_the_plaintext_without_a_copy() {
    let payload = sample();
    let parsed = parse(&payload).expect("strict reader");
    assert_eq!(parsed.seed_bytes().as_ptr(), payload[1..].as_ptr());
    assert_eq!(parsed.seed_bytes(), mothers::provisioning_a());
}

#[test]
fn a_sender_is_ordered_by_its_account_and_then_by_its_device() {
    let low = CarriedSender::from_parts([1; 32], [9; 32]);
    let same_account = CarriedSender::from_parts([1; 32], [10; 32]);
    let high = CarriedSender::from_parts([2; 32], [0; 32]);
    assert!(low < same_account && same_account < high);
}

#[test]
fn an_unknown_version_is_refused() {
    let mut payload = sample();
    payload[0] = 2;
    assert_eq!(parse(&payload).err(), Some(PayloadError::UnknownVersion));
}

#[test]
fn an_empty_payload_and_a_payload_cut_short_are_refused() {
    let payload = sample();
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
    let payload = sample();
    // The two bytes of the empty correspondent count and one byte of the last
    // grant record.
    assert_eq!(
        parse(&payload[..payload.len() - CORRESPONDENT_COUNT_BYTES - 1]).err(),
        Some(PayloadError::Grant(WriteGrantError::Truncated))
    );
}

#[test]
fn a_byte_after_the_carried_set_refuses_the_payload() {
    let mut payload = sample();
    payload.push(0);
    assert_eq!(parse(&payload).err(), Some(PayloadError::TrailingBytes));
}

#[test]
fn a_count_above_the_total_is_refused() {
    let mut payload = sample();
    let total_offset = count_offset() - 4;
    payload[total_offset..total_offset + 4].copy_from_slice(&2_u32.to_be_bytes());
    assert_eq!(parse(&payload).err(), Some(PayloadError::CountAboveTotal));
}

#[test]
fn a_count_above_the_entries_present_is_refused() {
    let mut payload = sample();
    let total_offset = count_offset() - 4;
    payload[total_offset..total_offset + 4].copy_from_slice(&9_u32.to_be_bytes());
    payload[count_offset()..count_offset() + 2].copy_from_slice(&4_u16.to_be_bytes());
    assert_eq!(parse(&payload).err(), Some(PayloadError::Truncated));
}

#[test]
fn entries_out_of_order_are_refused() {
    let payload = sample();
    let (first, second) = (entry_start(0), entry_start(1));
    let mut swapped = payload.clone();
    swapped[first..first + ENTRY_BYTES].copy_from_slice(&payload[second..second + ENTRY_BYTES]);
    swapped[second..second + ENTRY_BYTES].copy_from_slice(&payload[first..first + ENTRY_BYTES]);
    assert_eq!(parse(&swapped).err(), Some(PayloadError::NotAscending));
}

#[test]
fn a_repeated_entry_is_refused() {
    let payload = sample();
    let (first, second) = (entry_start(0), entry_start(1));
    let mut repeated = payload.clone();
    repeated[second..second + ENTRY_BYTES].copy_from_slice(&payload[first..first + ENTRY_BYTES]);
    assert_eq!(parse(&repeated).err(), Some(PayloadError::NotAscending));
}

#[test]
fn a_grant_record_that_is_not_canonical_is_refused() {
    let mut payload = sample();
    let version_byte = entry_start(1) + GRANT_SENDER_BYTES;
    payload[version_byte] = 9;
    assert_eq!(
        parse(&payload).err(),
        Some(PayloadError::Grant(WriteGrantError::UnsupportedVersion))
    );
}

#[test]
fn the_seed_length_is_the_one_the_seed_reader_requires() {
    assert!(crate::test_seed::from_provisioning(&[b'a'; SEED_LEN]).is_ok());
    assert_eq!(
        crate::test_seed::from_provisioning(&[b'a'; SEED_LEN - 1]).err(),
        Some(SeedError::WrongLength)
    );
}

/// A carried set that is not strictly ascending, out of order or with a
/// repeated account, refuses the payload.
#[test]
fn a_carried_set_that_is_not_strictly_ascending_refuses_the_payload() {
    let cases = [
        (
            "a_carried_set_out_of_order_refuses_the_payload",
            [[0x40; 32], [0x10; 32]],
        ),
        (
            "a_carried_set_with_a_repeated_account_refuses_the_payload",
            [[0x10; 32], [0x10; 32]],
        ),
    ];
    for (case, accounts) in cases {
        let payload = sample();
        let refused = with_section(&payload, &section_of(&accounts));
        assert_eq!(
            parse(&refused).err(),
            Some(PayloadError::CorrespondentsNotAscending),
            "{case}"
        );
    }
}

#[test]
fn a_carried_set_naming_the_sender_account_refuses_the_payload() {
    let payload = sample();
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
    let payload = sample();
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
    let payload = sample();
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
            - FRAME_OVERHEAD_BYTES
            - PAYLOAD_HEADER_BYTES
            - CORRESPONDENT_COUNT_BYTES)
            / ACCOUNT_ID_LEN
    );
    // The bound is tight for a frame with two empty records: the largest count
    // fits the bucket and one more does not.
    let frame = |count: usize| {
        FRAME_OVERHEAD_BYTES
            + PAYLOAD_HEADER_BYTES
            + CORRESPONDENT_COUNT_BYTES
            + count * ACCOUNT_ID_LEN
    };
    assert!(frame(MAX_CARRIED_CORRESPONDENTS) <= MAX_PROVISIONING_FRAME_BYTES);
    assert!(frame(MAX_CARRIED_CORRESPONDENTS + 1) > MAX_PROVISIONING_FRAME_BYTES);
}

/// Naming every field with no `..` makes a field added later fail to compile
/// until it is classified.
#[test]
fn the_secret_fields_of_a_payload_are_wiped_holders() {
    const _: fn(ReceivedCarriedGrant) -> ReceivedWriteGrant =
        |ReceivedCarriedGrant { sender: _, grant }| grant;
    const _: fn(ProvisioningPayload<'static>) -> (Vec<ReceivedCarriedGrant>, CarriedAccounts) =
        |ProvisioningPayload {
             seed: _,
             nonce: _,
             total_grant_count: _,
             grants,
             correspondents,
         }| (grants, correspondents);
    assert!(implements!(ReceivedWriteGrant: ZeroizeOnDrop));
    assert!(implements!(CarriedAccounts: ZeroizeOnDrop));
}

#[test]
fn the_holders_implement_no_copy_or_print() {
    assert!(!implements!(ReceivedCarriedGrant: Clone));
    assert!(!implements!(ReceivedCarriedGrant: std::fmt::Debug));
    assert!(!implements!(ReceivedCarriedGrant: std::fmt::Display));
    assert!(!implements!(ProvisioningPayload<'static>: Clone));
    assert!(!implements!(ProvisioningPayload<'static>: std::fmt::Debug));
    assert!(!implements!(ProvisioningPayload<'static>: std::fmt::Display));
}
