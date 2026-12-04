// SPDX-License-Identifier: AGPL-3.0-only
//! The layout, the cap and the structural refusals of `HandleEntry` (spec
//! 3.6.4, refusal steps 1 to 3).

use super::*;

/// An entry with the given name and network id and recognisable filler bytes.
fn entry_with(kind: HandleKind, name: &[u8], network_id: &[u8]) -> SignedHandleEntry {
    SignedHandleEntry {
        fields: HandleEntry {
            kind,
            name: HandleNameField::new(name.to_vec()).expect("short name"),
            account_id: [0xa1; ACCOUNT_ID_BYTES],
            identity_public_key: [0x05; IDENTITY_PUBLIC_KEY_BYTES],
            identity_pq_public_key: Box::new([0xb2; IDENTITY_PQ_PUBLIC_KEY_BYTES]),
            network_id: NetworkId::new(network_id.to_vec()).expect("network id"),
            version: 0x0102_0304_0506_0708,
            published_at: 0x1112_1314_1516_1718,
        },
        signature: RecordSignature::new(
            [0xc3; CLASSICAL_SIGNATURE_BYTES],
            Box::new([0xd4; POST_QUANTUM_SIGNATURE_BYTES]),
        ),
    }
}

fn sample() -> SignedHandleEntry {
    entry_with(HandleKind::Entry, b"alice", b"net")
}

/// The fields of [`sample`] in layout order, written out by hand.
fn sample_fields_by_hand() -> Vec<u8> {
    [
        &[0x01, 5][..],
        b"alice",
        &[0xa1; 32],
        &[0x05; 33],
        &[0xb2; 2592],
        &[3],
        b"net",
        &[1, 2, 3, 4, 5, 6, 7, 8],
        &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18],
    ]
    .concat()
}

#[test]
fn the_signed_message_is_the_domain_then_the_fields_in_spec_order() {
    let expected = [
        b"pigeon.handle-entry.v1".as_slice(),
        &sample_fields_by_hand(),
    ]
    .concat();
    assert_eq!(sample().fields.signed_message(), expected);
}

#[test]
fn the_signed_fields_are_the_signed_message_without_the_domain() {
    assert_eq!(sample().fields.signed_fields(), sample_fields_by_hand());
}

#[test]
fn the_encoding_is_the_fields_then_the_classical_then_the_pq_signature() {
    let expected = [
        sample_fields_by_hand().as_slice(),
        &[0xc3; 64],
        &[0xd4; 4627],
    ]
    .concat();
    assert_eq!(sample().encode(), expected);
}

#[test]
fn the_kind_bytes_are_one_for_an_entry_and_two_for_a_withdrawal() {
    assert_eq!(HandleKind::Entry.byte(), 0x01);
    assert_eq!(HandleKind::Withdrawal.byte(), 0x02);
    assert_eq!(HandleKind::from_byte(0x01), Some(HandleKind::Entry));
    assert_eq!(HandleKind::from_byte(0x02), Some(HandleKind::Withdrawal));
    for byte in [0x00, 0x03, 0xff] {
        assert_eq!(HandleKind::from_byte(byte), None);
    }
}

#[test]
fn an_entry_and_a_withdrawal_decode_to_their_own_values() {
    for kind in [HandleKind::Entry, HandleKind::Withdrawal] {
        let entry = entry_with(kind, b"bob", b"n");
        assert_eq!(SignedHandleEntry::decode(&entry.encode()), Ok(entry));
    }
}

#[test]
fn the_cap_is_the_exact_size_of_an_entry_with_every_field_at_its_maximum() {
    let largest = entry_with(HandleKind::Entry, &[b'a'; 24], &[b'n'; 255]);
    let bytes = largest.encode();
    assert_eq!(bytes.len(), MAX_HANDLE_ENTRY_ENCODED);
    assert_eq!(
        largest.fields.signed_message().len(),
        MAX_HANDLE_ENTRY_SIGNED_BYTES
    );
    assert_eq!(SignedHandleEntry::decode(&bytes), Ok(largest));
}

#[test]
fn the_cap_and_the_signed_bytes_are_the_numbers_of_the_spec() {
    assert_eq!(MAX_HANDLE_ENTRY_ENCODED, 7646);
    assert_eq!(MAX_HANDLE_ENTRY_SIGNED_BYTES, 2977);
    assert_eq!(HANDLE_ENTRY_LIFETIME_SECONDS, 7_776_000);
}

#[test]
fn one_byte_over_the_cap_is_refused_before_the_kind_is_read() {
    let mut bytes = vec![0xff; MAX_HANDLE_ENTRY_ENCODED + 1];
    assert_eq!(
        SignedHandleEntry::decode(&bytes),
        Err(HandleEntryEncodingError::TooLarge(7647))
    );
    bytes.pop();
    assert_eq!(
        SignedHandleEntry::decode(&bytes),
        Err(HandleEntryEncodingError::UnknownKind(0xff))
    );
}

#[test]
fn a_kind_outside_the_closed_list_is_refused_before_the_rest_is_read() {
    for kind in [0x00, 0x03] {
        assert_eq!(
            SignedHandleEntry::decode(&[kind]),
            Err(HandleEntryEncodingError::UnknownKind(kind))
        );
        let mut bytes = sample().encode();
        bytes[0] = kind;
        assert_eq!(
            SignedHandleEntry::decode(&bytes),
            Err(HandleEntryEncodingError::UnknownKind(kind))
        );
    }
}

#[test]
fn a_name_longer_than_twenty_four_bytes_is_refused() {
    let mut bytes = vec![0x01, 25];
    bytes.extend_from_slice(&[b'a'; 25]);
    bytes.extend_from_slice(&sample_fields_by_hand()[7..]);
    assert_eq!(
        SignedHandleEntry::decode(&bytes),
        Err(HandleEntryEncodingError::NameLength(25))
    );
    assert_eq!(
        HandleNameField::new(vec![b'a'; 25]),
        Err(HandleEntryEncodingError::NameLength(25))
    );
    assert!(HandleNameField::new(vec![b'a'; 24]).is_ok());
}

#[test]
fn an_empty_network_id_is_refused() {
    let bytes = sample().encode();
    let network_at = 2 + 5 + 32 + 33 + 2592;
    let empty = [&bytes[..network_at], &[0], &bytes[network_at + 1 + 3..]].concat();
    assert_eq!(
        SignedHandleEntry::decode(&empty),
        Err(HandleEntryEncodingError::NetworkIdLength(0))
    );
}

#[test]
fn a_record_cut_anywhere_is_truncated() {
    let bytes = sample().encode();
    for len in [0, 1, 2, 7, 100, bytes.len() - 4627, bytes.len() - 1] {
        assert_eq!(
            SignedHandleEntry::decode(&bytes[..len]),
            Err(HandleEntryEncodingError::Truncated),
            "cut at {len}"
        );
    }
}

#[test]
fn a_byte_after_the_pq_signature_is_refused() {
    let mut bytes = sample().encode();
    bytes.push(0);
    assert_eq!(
        SignedHandleEntry::decode(&bytes),
        Err(HandleEntryEncodingError::TrailingBytes(1))
    );
}

#[test]
fn the_debug_form_shows_no_key_or_name_bytes() {
    let text = format!("{:?}", sample());
    assert!(text.contains("a1a1a1a1.."), "{text}");
    assert!(!text.contains("alice"), "{text}");
    assert!(!text.contains("178, 178"), "{text}");
}
