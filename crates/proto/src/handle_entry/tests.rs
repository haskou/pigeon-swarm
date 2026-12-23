// SPDX-License-Identifier: AGPL-3.0-only
//! The layout, the cap and the structural refusals of `HandleEntry` (spec
//! 3.6.4, refusal steps 1 to 3).

use super::*;

/// The closed list of the `kind` byte (ADR 0011 section 2.2): what a record says and the index
/// it is for, each value written out.
const KINDS: [(u8, HandleKind, HandleIndexKind); 4] = [
    (0x03, HandleKind::Entry, HandleIndexKind::FullHandle),
    (0x04, HandleKind::Withdrawal, HandleIndexKind::FullHandle),
    (0x05, HandleKind::Entry, HandleIndexKind::Name),
    (0x06, HandleKind::Withdrawal, HandleIndexKind::Name),
];

/// An entry with the given name and network id and recognisable filler bytes.
fn entry_with(
    kind: HandleKind,
    index: HandleIndexKind,
    name: &[u8],
    network_id: &[u8],
) -> SignedHandleEntry {
    SignedHandleEntry {
        fields: HandleEntry {
            kind,
            index,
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
    entry_with(
        HandleKind::Entry,
        HandleIndexKind::FullHandle,
        b"alice",
        b"net",
    )
}

/// The fields of [`sample`] in layout order, written out by hand.
fn sample_fields_by_hand() -> Vec<u8> {
    fields_by_hand(0x03)
}

/// The fields of the sample record whose `kind` byte is `kind_byte`, written out by hand.
fn fields_by_hand(kind_byte: u8) -> Vec<u8> {
    [
        &[kind_byte, 5][..],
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
fn the_signed_message_of_each_kind_and_index_is_the_domain_then_the_fields_in_spec_order() {
    for (kind_byte, kind, index) in KINDS {
        let expected = [
            b"pigeon.handle-entry.v1".as_slice(),
            &fields_by_hand(kind_byte),
        ]
        .concat();
        let entry = entry_with(kind, index, b"alice", b"net");
        // The first bytes alone first, so a failure is one line and not two records.
        assert_eq!(
            entry.fields.signed_message()[..24],
            expected[..24],
            "{kind:?} for {index:?}"
        );
        assert!(
            entry.fields.signed_message() == expected,
            "{kind:?} for {index:?}: a field after the name"
        );
    }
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

/// One layout for the four kinds, so the length does not say which one a record is.
#[test]
fn each_kind_byte_reads_back_as_its_own_kind_and_index() {
    for (kind_byte, kind, index) in KINDS {
        let entry = entry_with(kind, index, b"bob", b"n");
        let bytes = entry.encode();
        assert_eq!(bytes[0], kind_byte, "{kind:?} for {index:?}");
        let decoded = SignedHandleEntry::decode(&bytes).expect("decodes");
        assert_eq!((decoded.fields.kind, decoded.fields.index), (kind, index));
        assert_eq!(decoded, entry);
        assert_eq!(bytes.len(), 7371, "{kind:?} for {index:?}");
    }
}

#[test]
fn the_cap_is_the_exact_size_of_an_entry_with_every_field_at_its_maximum() {
    for (_, kind, index) in KINDS {
        let largest = entry_with(kind, index, &[b'a'; 24], &[b'n'; 255]);
        let bytes = largest.encode();
        assert_eq!(bytes.len(), MAX_HANDLE_ENTRY_ENCODED);
        assert_eq!(
            largest.fields.signed_message().len(),
            MAX_HANDLE_ENTRY_SIGNED_BYTES
        );
        let decoded = SignedHandleEntry::decode(&bytes).expect("decodes");
        assert!(decoded == largest, "{kind:?} for {index:?}");
    }
}

#[test]
fn the_cap_and_the_signed_bytes_are_the_numbers_of_the_spec() {
    assert_eq!(MAX_HANDLE_ENTRY_ENCODED, 7646);
    assert_eq!(MAX_HANDLE_ENTRY_SIGNED_BYTES, 2977);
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
    // `0x01` and `0x02` named no index; they are retired and stay unknown.
    for kind in [0x00, 0x01, 0x02, 0x07, 0xff] {
        assert_eq!(
            SignedHandleEntry::decode(&[kind]),
            Err(HandleEntryEncodingError::UnknownKind(kind))
        );
        // A name length over the cap behind it is not reported.
        assert_eq!(
            SignedHandleEntry::decode(&[kind, 25]),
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
    let mut bytes = vec![0x03, 25];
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
    assert!(text.contains("index: FullHandle"), "{text}");
    assert!(!text.contains("178, 178"), "{text}");
}
