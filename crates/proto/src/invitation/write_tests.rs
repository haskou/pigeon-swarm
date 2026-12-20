// SPDX-License-Identifier: AGPL-3.0-only
//! The writer: what it makes is what the reader accepts, field by field, at the
//! caps, and it refuses the lists the reader would refuse.

use super::{
    Invitation, InvitationEntry, InvitationError, MAX_ENTRIES, MAX_PAYLOAD_BYTES, MAX_TEXT_BYTES,
};
use crate::mailbox_v1::AdmissionTokenBytes;

/// RFC 8032 section 7.1 test 1 public key.
const KEY: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
const TOKEN: [u8; 32] = [0x7e; 32];
const NOW_MS: u64 = 1_800_000_000_000;
const EXPIRES_MS: u64 = NOW_MS + 86_400_000;

/// `/ip4/<a>/tcp/<port>/p2p/<KEY>`.
fn ip4_entry(last: u8, port: u16) -> InvitationEntry {
    let mut bytes = vec![0x04, 1, 2, 3, last, 0x06];
    bytes.extend_from_slice(&port.to_be_bytes());
    bytes.extend_from_slice(&[0xa5, 0x03, 0x26, 0x00, 0x24, 0x08, 0x01, 0x12, 0x20]);
    bytes.extend_from_slice(&KEY);
    InvitationEntry::from_bytes(&bytes).unwrap()
}

/// `/ip6/<2a00:1450::last>/udp/<port>/quic-v1/p2p/<KEY>`, 64 bytes.
fn ip6_entry(last: u8) -> InvitationEntry {
    let mut bytes = vec![0x29, 0x2a, 0x00, 0x14, 0x50];
    bytes.extend_from_slice(&[0; 11]);
    bytes.push(last);
    bytes.extend_from_slice(&[0x91, 0x02, 0x0f, 0xa1, 0xcd, 0x03]);
    bytes.extend_from_slice(&[0xa5, 0x03, 0x26, 0x00, 0x24, 0x08, 0x01, 0x12, 0x20]);
    bytes.extend_from_slice(&KEY);
    InvitationEntry::from_bytes(&bytes).unwrap()
}

fn token() -> AdmissionTokenBytes {
    AdmissionTokenBytes::from_array(&TOKEN)
}

fn entry_bytes(invitation: &Invitation) -> Vec<Vec<u8>> {
    invitation
        .entries()
        .iter()
        .map(|entry| entry.as_ref().to_vec())
        .collect()
}

#[test]
fn the_known_text_is_what_the_writer_makes() {
    let known = "PIGEON://INVITE/040000D37HMD800004RG80820C20C3X1MM1JC014100H486QBAC030NH1AVXAJZYTF4P81ST1VGQ5WYTMRHJBBR239MFE1TH38";
    let expires_ms = NOW_MS + 7 * 86_400_000;
    let invitation = Invitation::new(expires_ms, None, vec![ip4_entry(4, 4001)]);
    assert_eq!(invitation.unwrap().to_text().as_str(), known);
}

#[test]
fn what_the_writer_makes_the_reader_reads_back() {
    let entries = vec![ip4_entry(4, 4001), ip4_entry(5, 4001), ip6_entry(9)];
    let written = Invitation::new(EXPIRES_MS, Some((token(), 2)), entries.clone()).unwrap();
    let text = written.to_text();
    let read = Invitation::parse(text.as_bytes(), NOW_MS).unwrap();
    assert_eq!(read.expires_at_ms(), EXPIRES_MS);
    assert_eq!(entry_bytes(&read), entry_bytes(&written));
    assert_eq!(read.issuer(), Some(&entries[2]));
    assert_eq!(read.admission_token().unwrap().as_wire_bytes(), &TOKEN);
}

#[test]
fn an_invitation_without_a_token_reads_back_without_one() {
    let written = Invitation::new(EXPIRES_MS, None, vec![ip4_entry(4, 4001)]).unwrap();
    let read = Invitation::parse(written.to_text().as_bytes(), NOW_MS).unwrap();
    assert!(read.admission_token().is_none());
    assert!(read.issuer().is_none());
}

#[test]
fn the_largest_invitation_is_written_at_the_exact_caps() {
    let entries: Vec<InvitationEntry> = (1..=8).map(ip6_entry).collect();
    assert_eq!(entries.len(), MAX_ENTRIES);
    let written = Invitation::new(EXPIRES_MS, Some((token(), 7)), entries).unwrap();
    assert_eq!(super::write::payload_of(&written).len(), MAX_PAYLOAD_BYTES);
    let text = written.to_text();
    assert_eq!(text.len(), MAX_TEXT_BYTES - 2, "the text without a CRLF");
    assert_eq!(
        Invitation::parse(text.as_bytes(), NOW_MS)
            .unwrap()
            .entries()
            .len(),
        8
    );
}

#[test]
fn the_text_is_upper_case_with_no_separator() {
    let text = Invitation::new(EXPIRES_MS, None, vec![ip4_entry(4, 4001)])
        .unwrap()
        .to_text();
    assert!(text.starts_with("PIGEON://INVITE/"));
    assert!(
        text["PIGEON://INVITE/".len()..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase())
    );
}

#[test]
fn no_entry_or_nine_entries_are_refused() {
    assert_eq!(
        Invitation::new(EXPIRES_MS, None, Vec::new()).err(),
        Some(InvitationError::EntryCount)
    );
    let nine: Vec<InvitationEntry> = (1..=9).map(ip6_entry).collect();
    assert_eq!(
        Invitation::new(EXPIRES_MS, None, nine).err(),
        Some(InvitationError::EntryCount)
    );
}

#[test]
fn entries_out_of_order_or_repeated_are_refused() {
    let low = ip4_entry(4, 4001);
    let high = ip4_entry(5, 4001);
    assert!(Invitation::new(EXPIRES_MS, None, vec![low.clone(), high.clone()]).is_ok());
    assert_eq!(
        Invitation::new(EXPIRES_MS, None, vec![high, low.clone()]).err(),
        Some(InvitationError::Malformed)
    );
    assert_eq!(
        Invitation::new(EXPIRES_MS, None, vec![low.clone(), low]).err(),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn an_issuer_index_at_or_past_the_count_is_refused() {
    let entries = vec![ip4_entry(4, 4001), ip4_entry(5, 4001)];
    assert!(Invitation::new(EXPIRES_MS, Some((token(), 1)), entries.clone()).is_ok());
    assert_eq!(
        Invitation::new(EXPIRES_MS, Some((token(), 2)), entries).err(),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn an_entry_outside_the_four_shapes_or_the_class_cannot_be_made() {
    let mut loopback = ip4_entry(4, 4001).as_ref().to_vec();
    loopback[1..5].copy_from_slice(&[127, 0, 0, 1]);
    assert_eq!(
        InvitationEntry::from_bytes(&loopback).err(),
        Some(InvitationError::Malformed)
    );
    assert_eq!(
        InvitationEntry::from_bytes(&[]).err(),
        Some(InvitationError::Malformed)
    );
}

#[test]
fn the_payload_buffer_is_allocated_once_at_its_final_size() {
    let largest: Vec<InvitationEntry> = (1..=8).map(ip6_entry).collect();
    let cases = [
        Invitation::new(EXPIRES_MS, None, vec![ip4_entry(4, 4001)]).unwrap(),
        Invitation::new(
            EXPIRES_MS,
            Some((token(), 1)),
            vec![ip4_entry(4, 4001), ip6_entry(9)],
        )
        .unwrap(),
        Invitation::new(EXPIRES_MS, Some((token(), 7)), largest).unwrap(),
    ];
    for (index, invitation) in cases.iter().enumerate() {
        let payload = super::write::payload_of(invitation);
        assert_eq!(payload.capacity(), payload.len(), "case {index}");
    }
}

#[test]
fn the_payload_length_is_the_sum_of_its_fields() {
    // Version 1, expiry 8, flag 1, count 1, then the entry slots; a token adds
    // its 32 bytes and the issuer byte.
    let one = Invitation::new(EXPIRES_MS, None, vec![ip4_entry(4, 4001)]).unwrap();
    assert_eq!(
        super::write::payload_of(&one).len(),
        1 + 8 + 1 + 1 + (1 + 49)
    );
    let two = Invitation::new(
        EXPIRES_MS,
        Some((token(), 0)),
        vec![ip4_entry(4, 4001), ip6_entry(9)],
    )
    .unwrap();
    assert_eq!(
        super::write::payload_of(&two).len(),
        1 + 8 + 1 + 32 + 1 + 1 + (1 + 49) + (1 + 64)
    );
}
