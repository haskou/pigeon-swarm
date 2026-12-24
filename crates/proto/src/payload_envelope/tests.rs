// SPDX-License-Identifier: AGPL-3.0-only
//! The envelope on real bytes: every refusal of the canonical form, the size
//! limit on both sides, and the one-encoding property. No cryptography is
//! involved.

use super::{
    DELIVERY_ACK_BODY_BYTES, ENTRY_HEADER_BYTES, ENVELOPE_VERSION, EnvelopeLayout,
    MAX_ENVELOPE_BYTES, MAX_OWN_GRANT_BATCH_BODY_BYTES, MAX_TEXT_BODY_BYTES,
    MAX_TEXT_ENVELOPE_BYTES, MAX_WRITE_GRANT_BODY_BYTES, MESSAGE_ID_BODY_BYTES,
    PayloadEnvelopeError, PayloadKind, RESERVED_PAYLOAD_KINDS, SENDER_TIME_BODY_BYTES, check_plan,
    entry_header,
};

const TEXT: u8 = 0x01;
const GRANT: u8 = 0x0C;
const BATCH: u8 = 0x0D;
const ID: u8 = 0x0E;
const ACK: u8 = 0x0F;
const TIME: u8 = 0x10;

/// An envelope written by hand: the version byte, then each entry as its raw
/// kind byte, a 4-byte length and the body, with no check of any rule.
fn raw_envelope(version: u8, entries: &[(u8, &[u8])]) -> Vec<u8> {
    let mut bytes = vec![version];
    for (kind, body) in entries {
        bytes.push(*kind);
        bytes.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
        bytes.extend_from_slice(body);
    }
    bytes
}

fn envelope(entries: &[(u8, &[u8])]) -> Vec<u8> {
    raw_envelope(ENVELOPE_VERSION, entries)
}

fn locate(bytes: &[u8]) -> Result<EnvelopeLayout, PayloadEnvelopeError> {
    EnvelopeLayout::locate(bytes)
}

fn refusal(bytes: &[u8]) -> PayloadEnvelopeError {
    locate(bytes).unwrap_err()
}

/// A body of the given length that starts with a non-zero byte.
fn body_of(length: usize) -> Vec<u8> {
    vec![0x5A; length]
}

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// Frozen vector (ADR 0012 row V21): the version, a text entry with the body
/// `hello`, and a write grant entry whose 84-byte body has the shape of a
/// grant record (version 1, network id `abc`, 32 bytes of `0x11`, 32 bytes of
/// `0x22`, the counter 1, the node `node-a`). Changing a byte of it is a new
/// envelope version.
const FROZEN_VECTOR: &str = concat!(
    "01",
    "01",
    "00000005",
    "68656c6c6f",
    "0c",
    "00000054",
    "0103616263",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "0000000000000001",
    "066e6f64652d61",
);

/// Frozen vector (ADR 0012 row V21, spec §3.8.11): the version and the one
/// entry of kind `0x0D`, whose 151-byte body is a one-entry grant batch (batch
/// version 1, count 1, the account `0xAA` x 32, the key hash `0xBB` x 32, then
/// the grant record of the vector above). Changing a byte of it is a new
/// envelope version.
const ONE_ENTRY_BATCH_VECTOR: &str = concat!(
    "01",
    "0d",
    "00000097",
    "01",
    "0001",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "0103616263",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "0000000000000001",
    "066e6f64652d61",
);

/// Frozen vector (ADR 0012 row V21, ADR 0021 section 2.6.2): the version, a
/// text entry with the body `hello`, the message id entry (16 bytes of
/// `0x33`) and a delivery acknowledgement entry (16 bytes of `0x44`). Changing
/// a byte of it is a new envelope version.
const TEXT_ID_ACK_VECTOR: &str = concat!(
    "01",
    "01",
    "00000005",
    "68656c6c6f",
    "0e",
    "00000010",
    "33333333333333333333333333333333",
    "0f",
    "00000010",
    "44444444444444444444444444444444",
);

/// Frozen vector (ADR 0012 row V21, ADR 0021 section 2.6.2): the version, a
/// text entry with the body `hello`, the message id entry (16 bytes of
/// `0x33`), a delivery acknowledgement entry (16 bytes of `0x44`) and a
/// sender time entry (the 8 bytes `0x0000018e23f14c00`, 1 710 000 000 000
/// ms). Changing a byte of it is a new envelope version.
const TEXT_ID_ACK_TIME_VECTOR: &str = concat!(
    "01",
    "01",
    "00000005",
    "68656c6c6f",
    "0e",
    "00000010",
    "33333333333333333333333333333333",
    "0f",
    "00000010",
    "44444444444444444444444444444444",
    "10",
    "00000008",
    "0000018e23f14c00",
);

#[test]
fn a_text_entry_round_trips() {
    let bytes = envelope(&[(TEXT, b"hello")]);
    let layout = locate(&bytes).unwrap();
    assert_eq!(layout.body(PayloadKind::Text, &bytes), Some(&b"hello"[..]));
    assert_eq!(layout.body(PayloadKind::WriteGrant, &bytes), None);
}

#[test]
fn a_write_grant_entry_round_trips() {
    let grant = body_of(MAX_WRITE_GRANT_BODY_BYTES);
    let bytes = envelope(&[(GRANT, &grant)]);
    let layout = locate(&bytes).unwrap();
    assert_eq!(
        layout.body(PayloadKind::WriteGrant, &bytes),
        Some(&grant[..])
    );
    assert_eq!(layout.body(PayloadKind::Text, &bytes), None);
}

#[test]
fn text_and_grant_round_trip_in_kind_order() {
    let grant = body_of(77);
    let bytes = envelope(&[(TEXT, b"hello"), (GRANT, &grant)]);
    let layout = locate(&bytes).unwrap();
    assert_eq!(layout.body(PayloadKind::Text, &bytes), Some(&b"hello"[..]));
    assert_eq!(
        layout.body(PayloadKind::WriteGrant, &bytes),
        Some(&grant[..])
    );
}

#[test]
fn the_frozen_vector_decodes_to_its_entries() {
    let bytes = from_hex(FROZEN_VECTOR);
    assert_eq!(bytes.len(), 100);
    let layout = locate(&bytes).unwrap();
    assert_eq!(layout.range(PayloadKind::Text), Some(&(6..11)));
    assert_eq!(layout.range(PayloadKind::WriteGrant), Some(&(16..100)));
    assert_eq!(layout.body(PayloadKind::Text, &bytes), Some(&b"hello"[..]));
    let grant = layout.body(PayloadKind::WriteGrant, &bytes).unwrap();
    assert_eq!(&grant[..5], &[0x01, 0x03, b'a', b'b', b'c']);
}

#[test]
fn the_frozen_one_entry_batch_vector_decodes_to_its_entry() {
    let bytes = from_hex(ONE_ENTRY_BATCH_VECTOR);
    assert_eq!(bytes.len(), 157);
    let layout = locate(&bytes).unwrap();
    assert_eq!(layout.range(PayloadKind::OwnGrantBatch), Some(&(6..157)));
    assert_eq!(layout.range(PayloadKind::Text), None);
    assert_eq!(layout.range(PayloadKind::WriteGrant), None);
    assert!(layout.is_only(PayloadKind::OwnGrantBatch));
    let body = layout.body(PayloadKind::OwnGrantBatch, &bytes).unwrap();
    assert_eq!(&body[..3], &[0x01, 0x00, 0x01]);
    assert_eq!(body.len(), 3 + 32 + 32 + 84);
}

#[test]
fn kind_0x0d_decodes_and_is_no_longer_reserved() {
    assert_eq!(
        PayloadKind::from_byte(BATCH),
        Some(PayloadKind::OwnGrantBatch)
    );
    assert_eq!(PayloadKind::OwnGrantBatch.as_byte(), BATCH);
    assert!(!RESERVED_PAYLOAD_KINDS.contains(&BATCH));
    assert!(PayloadKind::ALL.contains(&PayloadKind::OwnGrantBatch));
    assert_eq!(
        PayloadKind::OwnGrantBatch.max_body_bytes(),
        MAX_OWN_GRANT_BATCH_BODY_BYTES
    );
    // The cap is the whole room of the envelope after one entry header.
    assert_eq!(MAX_OWN_GRANT_BATCH_BODY_BYTES, MAX_ENVELOPE_BYTES - 1 - 5);
}

#[test]
fn the_batch_kind_sorts_after_the_text_and_the_grant_kinds() {
    let body = body_of(10);
    let bytes = envelope(&[(TEXT, b"hello"), (GRANT, &body), (BATCH, &body)]);
    let layout = locate(&bytes).unwrap();
    assert!(layout.range(PayloadKind::OwnGrantBatch).is_some());
    assert!(!layout.is_only(PayloadKind::OwnGrantBatch));
    assert_eq!(
        refusal(&envelope(&[(BATCH, &body), (GRANT, &body)])),
        PayloadEnvelopeError::KindOutOfOrder
    );
    assert_eq!(
        refusal(&envelope(&[(BATCH, &body), (BATCH, &body)])),
        PayloadEnvelopeError::KindOutOfOrder
    );
}

#[test]
fn a_batch_body_at_the_room_of_the_envelope_is_accepted_and_one_byte_more_is_not() {
    let at_the_cap = envelope(&[(BATCH, &body_of(MAX_OWN_GRANT_BATCH_BODY_BYTES))]);
    assert_eq!(at_the_cap.len(), MAX_ENVELOPE_BYTES);
    assert!(locate(&at_the_cap).is_ok());
    assert_eq!(
        entry_header(
            PayloadKind::OwnGrantBatch,
            MAX_OWN_GRANT_BATCH_BODY_BYTES + 1
        ),
        Err(PayloadEnvelopeError::BodyTooLarge)
    );
    assert_eq!(
        entry_header(PayloadKind::OwnGrantBatch, 0),
        Err(PayloadEnvelopeError::EmptyBody)
    );
}

#[test]
fn is_only_names_a_kind_that_has_no_other_entry_beside_it() {
    let body = body_of(10);
    let text_only = locate(&envelope(&[(TEXT, b"hello")])).unwrap();
    let grant_and_batch = locate(&envelope(&[(GRANT, &body), (BATCH, &body)])).unwrap();
    assert!(text_only.is_only(PayloadKind::Text));
    assert!(!text_only.is_only(PayloadKind::OwnGrantBatch));
    assert!(!grant_and_batch.is_only(PayloadKind::OwnGrantBatch));
    assert!(!grant_and_batch.is_only(PayloadKind::WriteGrant));
    assert!(!EnvelopeLayout::default().is_only(PayloadKind::Text));
}

#[test]
fn an_unknown_version_is_refused() {
    for version in [0x02, 0x03, 0x7F, 0xFF] {
        let bytes = raw_envelope(version, &[(TEXT, b"hello")]);
        assert_eq!(refusal(&bytes), PayloadEnvelopeError::UnknownVersion);
    }
}

#[test]
fn a_version_below_the_floor_is_refused() {
    let bytes = raw_envelope(0x00, &[(TEXT, b"hello")]);
    assert_eq!(refusal(&bytes), PayloadEnvelopeError::UnknownVersion);
}

#[test]
fn an_unknown_kind_is_refused_before_its_length_is_read() {
    // The length 0xFFFFFFFF would be Truncated or BodyTooLarge if it were read.
    for kind in [0x11, 0x05, 0xFF] {
        let bytes = [ENVELOPE_VERSION, kind, 0xFF, 0xFF, 0xFF, 0xFF];
        assert_eq!(refusal(&bytes), PayloadEnvelopeError::UnknownKind, "{kind}");
    }
}

#[test]
fn every_reserved_kind_is_refused_until_implemented() {
    for kind in RESERVED_PAYLOAD_KINDS {
        let bytes = envelope(&[(kind, &[0x01])]);
        assert_eq!(refusal(&bytes), PayloadEnvelopeError::UnknownKind, "{kind}");
    }
}

#[test]
fn kind_zero_is_never_a_kind() {
    assert_eq!(PayloadKind::from_byte(0x00), None);
    assert_eq!(
        refusal(&envelope(&[(0x00, &[0x01])])),
        PayloadEnvelopeError::UnknownKind
    );
    assert_eq!(
        refusal(&[ENVELOPE_VERSION, 0, 0, 0, 0, 0]),
        PayloadEnvelopeError::UnknownKind
    );
}

#[test]
fn an_envelope_with_a_trailing_byte_is_refused() {
    let valid = envelope(&[(TEXT, b"hello")]);
    for extra in [1_usize, 4] {
        let mut bytes = valid.clone();
        bytes.extend(std::iter::repeat_n(0x00, extra));
        assert_eq!(refusal(&bytes), PayloadEnvelopeError::Truncated, "{extra}");
    }
}

#[test]
fn an_oversize_envelope_is_refused_before_its_version_is_read() {
    // A wrong first byte would be UnknownVersion if the size were not first.
    let mut bytes = vec![0x00; MAX_ENVELOPE_BYTES + 1];
    assert_eq!(MAX_ENVELOPE_BYTES + 1, 258_033);
    assert_eq!(refusal(&bytes), PayloadEnvelopeError::TooLarge);
    bytes[0] = ENVELOPE_VERSION;
    assert_eq!(refusal(&bytes), PayloadEnvelopeError::TooLarge);
}

#[test]
fn an_envelope_at_the_size_limit_is_accepted() {
    let body = body_of(MAX_OWN_GRANT_BATCH_BODY_BYTES);
    let bytes = envelope(&[(BATCH, &body)]);
    assert_eq!(bytes.len(), 258_032);
    let layout = locate(&bytes).unwrap();
    assert_eq!(
        layout
            .body(PayloadKind::OwnGrantBatch, &bytes)
            .map(<[u8]>::len),
        Some(258_026)
    );
}

#[test]
fn the_envelope_of_the_longest_text_has_room_for_the_largest_grant_the_id_and_the_time() {
    assert_eq!(MAX_TEXT_ENVELOPE_BYTES, 60_631);
    assert_eq!(
        check_plan(&[
            (PayloadKind::Text, MAX_TEXT_BODY_BYTES),
            (PayloadKind::WriteGrant, MAX_WRITE_GRANT_BODY_BYTES),
            (PayloadKind::MessageId, 16),
            (PayloadKind::SenderTime, 8),
        ]),
        Ok(MAX_TEXT_ENVELOPE_BYTES)
    );
    assert_eq!(
        entry_header(PayloadKind::Text, MAX_TEXT_BODY_BYTES + 1),
        Err(PayloadEnvelopeError::BodyTooLarge)
    );
}

#[test]
fn a_body_longer_than_the_bytes_is_refused() {
    let mut bytes = envelope(&[(TEXT, b"hello")]);
    bytes.pop();
    assert_eq!(refusal(&bytes), PayloadEnvelopeError::Truncated);
    let declared_ten = [ENVELOPE_VERSION, TEXT, 0, 0, 0, 10, 1, 2, 3];
    assert_eq!(refusal(&declared_ten), PayloadEnvelopeError::Truncated);
}

#[test]
fn a_grant_body_over_its_cap_is_refused() {
    let body = body_of(MAX_WRITE_GRANT_BODY_BYTES + 1);
    assert_eq!(body.len(), 586);
    assert_eq!(
        refusal(&envelope(&[(GRANT, &body)])),
        PayloadEnvelopeError::BodyTooLarge
    );
}

#[test]
fn a_text_body_over_its_cap_is_refused_at_its_header() {
    let longest = body_of(MAX_TEXT_BODY_BYTES);
    let one_more = body_of(MAX_TEXT_BODY_BYTES + 1);

    assert!(locate(&envelope(&[(TEXT, &longest)])).is_ok());
    assert_eq!(
        refusal(&envelope(&[(TEXT, &one_more), (GRANT, b"grant")])),
        PayloadEnvelopeError::BodyTooLarge
    );
}

#[test]
fn a_body_over_its_cap_is_refused_before_the_bytes_are_checked() {
    // The bytes are missing too: the cap decides first, so no length of the
    // network reaches an offset sum.
    for declared in [586_u32, u32::MAX] {
        let mut bytes = vec![ENVELOPE_VERSION, GRANT];
        bytes.extend_from_slice(&declared.to_be_bytes());
        bytes.extend_from_slice(&[0x01, 0x02]);
        assert_eq!(
            refusal(&bytes),
            PayloadEnvelopeError::BodyTooLarge,
            "{declared}"
        );
    }
}

#[test]
fn an_empty_body_is_refused() {
    assert_eq!(
        refusal(&envelope(&[(TEXT, &[])])),
        PayloadEnvelopeError::EmptyBody
    );
    assert_eq!(
        refusal(&envelope(&[(TEXT, b"hello"), (GRANT, &[])])),
        PayloadEnvelopeError::EmptyBody
    );
}

#[test]
fn an_envelope_without_entries_is_refused() {
    assert_eq!(refusal(&[ENVELOPE_VERSION]), PayloadEnvelopeError::Empty);
}

#[test]
fn empty_bytes_are_refused() {
    assert_eq!(refusal(&[]), PayloadEnvelopeError::Truncated);
}

#[test]
fn a_repeated_kind_is_refused() {
    assert_eq!(
        refusal(&envelope(&[(TEXT, b"one"), (TEXT, b"two")])),
        PayloadEnvelopeError::KindOutOfOrder
    );
    assert_eq!(
        refusal(&envelope(&[(GRANT, b"one"), (GRANT, b"two")])),
        PayloadEnvelopeError::KindOutOfOrder
    );
}

#[test]
fn kinds_in_descending_order_are_refused() {
    assert_eq!(
        refusal(&envelope(&[(GRANT, b"one"), (TEXT, b"two")])),
        PayloadEnvelopeError::KindOutOfOrder
    );
}

#[test]
fn the_plan_refuses_an_envelope_over_the_limit_and_out_of_order() {
    assert_eq!(
        check_plan(&[(PayloadKind::Text, 5), (PayloadKind::WriteGrant, 77)]),
        Ok(1 + 5 + 5 + 5 + 77)
    );
    assert_eq!(check_plan(&[]), Err(PayloadEnvelopeError::Empty));
    assert_eq!(
        check_plan(&[(PayloadKind::OwnGrantBatch, MAX_OWN_GRANT_BATCH_BODY_BYTES)]),
        Ok(MAX_ENVELOPE_BYTES)
    );
    assert_eq!(
        check_plan(&[
            (PayloadKind::Text, 1),
            (PayloadKind::OwnGrantBatch, MAX_OWN_GRANT_BATCH_BODY_BYTES),
        ]),
        Err(PayloadEnvelopeError::TooLarge)
    );
    assert_eq!(
        check_plan(&[(PayloadKind::WriteGrant, 1), (PayloadKind::Text, 1)]),
        Err(PayloadEnvelopeError::KindOutOfOrder)
    );
    assert_eq!(
        check_plan(&[(PayloadKind::Text, 1), (PayloadKind::Text, 1)]),
        Err(PayloadEnvelopeError::KindOutOfOrder)
    );
    assert_eq!(
        check_plan(&[(PayloadKind::Text, 0)]),
        Err(PayloadEnvelopeError::EmptyBody)
    );
}

#[test]
fn a_header_for_a_body_over_its_cap_is_refused() {
    assert_eq!(
        entry_header(PayloadKind::WriteGrant, MAX_WRITE_GRANT_BODY_BYTES + 1),
        Err(PayloadEnvelopeError::BodyTooLarge)
    );
    assert_eq!(
        entry_header(PayloadKind::Text, MAX_TEXT_BODY_BYTES + 1),
        Err(PayloadEnvelopeError::BodyTooLarge)
    );
    assert_eq!(
        entry_header(PayloadKind::Text, 0),
        Err(PayloadEnvelopeError::EmptyBody)
    );
    assert_eq!(
        entry_header(PayloadKind::WriteGrant, 585),
        Ok([GRANT, 0, 0, 2, 0x49])
    );
    assert_eq!(ENTRY_HEADER_BYTES, 5);
}

#[test]
fn reserved_and_implemented_kinds_never_share_a_value() {
    for kind in PayloadKind::ALL {
        assert!(!RESERVED_PAYLOAD_KINDS.contains(&kind.as_byte()));
        assert_eq!(PayloadKind::from_byte(kind.as_byte()), Some(kind));
    }
    assert!(!RESERVED_PAYLOAD_KINDS.contains(&0x00));
    let mut sorted = RESERVED_PAYLOAD_KINDS;
    sorted.sort_unstable();
    assert!(
        sorted.windows(2).all(|pair| pair[0] < pair[1]),
        "no value twice"
    );
    assert_eq!(sorted, RESERVED_PAYLOAD_KINDS, "the table is kept in order");
}

#[test]
fn only_the_implemented_kind_bytes_have_a_kind() {
    let with_a_kind: Vec<u8> = (0..=u8::MAX)
        .filter(|byte| PayloadKind::from_byte(*byte).is_some())
        .collect();
    assert_eq!(with_a_kind, vec![TEXT, GRANT, BATCH, ID, ACK, TIME]);
}

#[test]
fn the_frozen_text_id_ack_vector_decodes_to_its_entries() {
    let bytes = from_hex(TEXT_ID_ACK_VECTOR);
    assert_eq!(bytes.len(), 53);
    let layout = locate(&bytes).unwrap();
    assert_eq!(layout.range(PayloadKind::Text), Some(&(6..11)));
    assert_eq!(layout.range(PayloadKind::MessageId), Some(&(16..32)));
    assert_eq!(layout.range(PayloadKind::DeliveryAck), Some(&(37..53)));
    assert_eq!(
        layout.body(PayloadKind::MessageId, &bytes),
        Some(&[0x33; 16][..])
    );
    assert_eq!(
        layout.body(PayloadKind::DeliveryAck, &bytes),
        Some(&[0x44; 16][..])
    );
}

#[test]
fn the_message_id_kind_is_0x0e_and_refuses_any_other_value() {
    assert_eq!(PayloadKind::MessageId.as_byte(), 0x0E);
    assert_eq!(PayloadKind::from_byte(0x0E), Some(PayloadKind::MessageId));
    assert!(!RESERVED_PAYLOAD_KINDS.contains(&0x0E));
    let with_the_kind: Vec<u8> = (0..=u8::MAX)
        .filter(|byte| PayloadKind::from_byte(*byte) == Some(PayloadKind::MessageId))
        .collect();
    assert_eq!(with_the_kind, vec![0x0E]);
}

#[test]
fn the_delivery_ack_kind_is_0x0f_and_refuses_any_other_value() {
    assert_eq!(PayloadKind::DeliveryAck.as_byte(), 0x0F);
    assert_eq!(PayloadKind::from_byte(0x0F), Some(PayloadKind::DeliveryAck));
    assert!(!RESERVED_PAYLOAD_KINDS.contains(&0x0F));
    let with_the_kind: Vec<u8> = (0..=u8::MAX)
        .filter(|byte| PayloadKind::from_byte(*byte) == Some(PayloadKind::DeliveryAck))
        .collect();
    assert_eq!(with_the_kind, vec![0x0F]);
}

#[test]
fn a_message_id_body_is_exactly_16_bytes() {
    assert_eq!(MESSAGE_ID_BODY_BYTES, 16);
    assert_eq!(PayloadKind::MessageId.fixed_body_bytes(), Some(16));
    assert_eq!(PayloadKind::MessageId.max_body_bytes(), 16);
    let bytes = envelope(&[(TEXT, b"hello"), (ID, &[0x00; 16])]);
    let layout = locate(&bytes).unwrap();
    assert_eq!(
        layout.body(PayloadKind::MessageId, &bytes),
        Some(&[0x00; 16][..])
    );
}

#[test]
fn a_delivery_ack_body_is_exactly_16_bytes() {
    assert_eq!(DELIVERY_ACK_BODY_BYTES, 16);
    assert_eq!(PayloadKind::DeliveryAck.fixed_body_bytes(), Some(16));
    assert_eq!(PayloadKind::DeliveryAck.max_body_bytes(), 16);
    let bytes = envelope(&[(ACK, &[0xFF; 16])]);
    let layout = locate(&bytes).unwrap();
    assert!(layout.is_only(PayloadKind::DeliveryAck));
    assert_eq!(
        layout.body(PayloadKind::DeliveryAck, &bytes),
        Some(&[0xFF; 16][..])
    );
}

/// An envelope whose one entry of `kind` declares `declared` body bytes and
/// carries only two: the length rule must decide before the bytes are read.
fn declared_entry(kind: u8, declared: u32) -> Vec<u8> {
    let mut bytes = vec![ENVELOPE_VERSION, kind];
    bytes.extend_from_slice(&declared.to_be_bytes());
    bytes.extend_from_slice(&[0x01, 0x02]);
    bytes
}

#[test]
fn a_message_id_body_of_any_other_length_is_refused_before_it_is_read() {
    for declared in [0_u32, 1, 15, 17, 32, u32::MAX] {
        assert_eq!(
            refusal(&declared_entry(ID, declared)),
            PayloadEnvelopeError::BodyLengthNotFixed,
            "{declared}"
        );
    }
    for length in [1_usize, 15, 17] {
        assert_eq!(
            refusal(&envelope(&[(ID, &body_of(length))])),
            PayloadEnvelopeError::BodyLengthNotFixed,
            "{length}"
        );
    }
}

#[test]
fn a_delivery_ack_body_of_any_other_length_is_refused_before_it_is_read() {
    for declared in [0_u32, 1, 15, 17, 32, u32::MAX] {
        assert_eq!(
            refusal(&declared_entry(ACK, declared)),
            PayloadEnvelopeError::BodyLengthNotFixed,
            "{declared}"
        );
    }
    for length in [1_usize, 15, 17] {
        assert_eq!(
            refusal(&envelope(&[(ACK, &body_of(length))])),
            PayloadEnvelopeError::BodyLengthNotFixed,
            "{length}"
        );
    }
}

#[test]
fn a_header_of_a_fixed_kind_is_written_only_for_its_length() {
    for kind in [PayloadKind::MessageId, PayloadKind::DeliveryAck] {
        assert_eq!(entry_header(kind, 16), Ok([kind.as_byte(), 0, 0, 0, 0x10]));
        for length in [0, 1, 15, 17] {
            assert_eq!(
                entry_header(kind, length),
                Err(PayloadEnvelopeError::BodyLengthNotFixed),
                "{length}"
            );
        }
    }
    assert_eq!(
        entry_header(PayloadKind::SenderTime, 8),
        Ok([TIME, 0, 0, 0, 0x08])
    );
    for length in [0, 1, 7, 9, 16] {
        assert_eq!(
            entry_header(PayloadKind::SenderTime, length),
            Err(PayloadEnvelopeError::BodyLengthNotFixed),
            "{length}"
        );
    }
    assert_eq!(
        check_plan(&[(PayloadKind::Text, 6), (PayloadKind::MessageId, 15)]),
        Err(PayloadEnvelopeError::BodyLengthNotFixed)
    );
    assert_eq!(
        check_plan(&[
            (PayloadKind::Text, 6),
            (PayloadKind::MessageId, 16),
            (PayloadKind::DeliveryAck, 16),
        ]),
        Ok(1 + 5 + 6 + 5 + 16 + 5 + 16)
    );
    assert_eq!(
        check_plan(&[(PayloadKind::Text, 6), (PayloadKind::SenderTime, 7)]),
        Err(PayloadEnvelopeError::BodyLengthNotFixed)
    );
    assert_eq!(
        check_plan(&[
            (PayloadKind::Text, 6),
            (PayloadKind::MessageId, 16),
            (PayloadKind::DeliveryAck, 16),
            (PayloadKind::SenderTime, 8),
        ]),
        Ok(1 + 5 + 6 + 5 + 16 + 5 + 16 + 5 + 8)
    );
}

#[test]
fn the_id_and_ack_kinds_sort_after_the_batch_kind() {
    let id = [0x07; 16];
    assert_eq!(
        refusal(&envelope(&[(ID, &id), (TEXT, b"hello")])),
        PayloadEnvelopeError::KindOutOfOrder
    );
    assert_eq!(
        refusal(&envelope(&[(ACK, &id), (ID, &id)])),
        PayloadEnvelopeError::KindOutOfOrder
    );
    assert_eq!(
        refusal(&envelope(&[(ID, &id), (ID, &id)])),
        PayloadEnvelopeError::KindOutOfOrder
    );
    assert_eq!(
        refusal(&envelope(&[(ACK, &id), (ACK, &id)])),
        PayloadEnvelopeError::KindOutOfOrder
    );
}

#[test]
fn the_frozen_text_id_ack_time_vector_decodes_to_its_entries() {
    let bytes = from_hex(TEXT_ID_ACK_TIME_VECTOR);
    assert_eq!(bytes.len(), 66);
    let layout = locate(&bytes).unwrap();
    assert_eq!(layout.range(PayloadKind::DeliveryAck), Some(&(37..53)));
    assert_eq!(layout.range(PayloadKind::SenderTime), Some(&(58..66)));
    assert_eq!(
        layout.body(PayloadKind::SenderTime, &bytes),
        Some(&1_710_000_000_000_u64.to_be_bytes()[..])
    );
}

#[test]
fn the_sender_time_kind_is_0x10_and_was_never_reserved() {
    assert_eq!(PayloadKind::SenderTime.as_byte(), 0x10);
    assert_eq!(PayloadKind::from_byte(0x10), Some(PayloadKind::SenderTime));
    assert_eq!(SENDER_TIME_BODY_BYTES, 8);
    assert_eq!(PayloadKind::SenderTime.fixed_body_bytes(), Some(8));
    assert_eq!(PayloadKind::SenderTime.max_body_bytes(), 8);
    assert!(PayloadKind::ALL.contains(&PayloadKind::SenderTime));
    assert!(!RESERVED_PAYLOAD_KINDS.contains(&0x10));
    assert_eq!(PayloadKind::from_byte(0x11), None);
}

#[test]
fn a_sender_time_entry_round_trips_with_every_value_canonical() {
    for time in [1_u64, 1_710_000_000_000, u64::MAX] {
        let bytes = envelope(&[(TEXT, b"hello"), (TIME, &time.to_be_bytes())]);
        let layout = locate(&bytes).unwrap();
        assert_eq!(
            layout.body(PayloadKind::SenderTime, &bytes),
            Some(&time.to_be_bytes()[..])
        );
        assert_eq!(rebuilt(&bytes, &layout), bytes);
    }
}

#[test]
fn a_sender_time_body_of_any_other_length_is_refused_before_it_is_read() {
    for declared in [0_u32, 1, 7, 9, 16, u32::MAX] {
        assert_eq!(
            refusal(&declared_entry(TIME, declared)),
            PayloadEnvelopeError::BodyLengthNotFixed,
            "{declared}"
        );
    }
    for length in [1_usize, 7, 9] {
        assert_eq!(
            refusal(&envelope(&[(TIME, &body_of(length))])),
            PayloadEnvelopeError::BodyLengthNotFixed,
            "{length}"
        );
    }
}

#[test]
fn a_second_sender_time_entry_is_refused_and_the_kind_sorts_last() {
    let time = [0x07; 8];
    assert_eq!(
        refusal(&envelope(&[(TIME, &time), (TIME, &time)])),
        PayloadEnvelopeError::KindOutOfOrder
    );
    assert_eq!(
        refusal(&envelope(&[(TIME, &time), (ACK, &[0x07; 16])])),
        PayloadEnvelopeError::KindOutOfOrder
    );
    assert_eq!(
        refusal(&envelope(&[(TIME, &time), (ID, &[0x07; 16])])),
        PayloadEnvelopeError::KindOutOfOrder
    );
    assert_eq!(
        check_plan(&[(PayloadKind::SenderTime, 8), (PayloadKind::SenderTime, 8)]),
        Err(PayloadEnvelopeError::KindOutOfOrder)
    );
    assert_eq!(
        check_plan(&[(PayloadKind::SenderTime, 8), (PayloadKind::MessageId, 16)]),
        Err(PayloadEnvelopeError::KindOutOfOrder)
    );
}

#[test]
fn is_only_sees_a_sender_time_entry_beside_another_kind() {
    let batch = body_of(144);
    let bytes = envelope(&[(BATCH, &batch), (TIME, &[0x07; 8])]);
    let layout = locate(&bytes).unwrap();
    assert!(!layout.is_only(PayloadKind::OwnGrantBatch));
    assert!(!layout.is_only(PayloadKind::SenderTime));
    let alone = locate(&envelope(&[(TIME, &[0x07; 8])])).unwrap();
    assert!(alone.is_only(PayloadKind::SenderTime));
}

/// A small deterministic generator, so the property test needs no dependency
/// and fails the same way on every run.
// pigeon-guards: allow(non-security-random): deterministic input generator of a property test; its values have no security role
struct XorShift(u64);

// pigeon-guards: allow(non-security-random): deterministic input generator of a property test; its values have no security role
impl XorShift {
    fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % u64::try_from(bound).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        u8::try_from(self.next_u64() & 0xFF).unwrap()
    }
}

/// Rebuilds an envelope from its layout with the sender-side functions only.
fn rebuilt(bytes: &[u8], layout: &EnvelopeLayout) -> Vec<u8> {
    let mut out = vec![ENVELOPE_VERSION];
    for kind in PayloadKind::ALL {
        if let Some(body) = layout.body(kind, bytes) {
            out.extend_from_slice(&entry_header(kind, body.len()).unwrap());
            out.extend_from_slice(body);
        }
    }
    out
}

#[test]
fn any_input_either_is_refused_or_re_encodes_to_the_same_bytes() {
    let grant = body_of(77);
    let seeds = [
        from_hex(TEXT_ID_ACK_VECTOR),
        from_hex(TEXT_ID_ACK_TIME_VECTOR),
        from_hex(ONE_ENTRY_BATCH_VECTOR),
        envelope(&[(TEXT, b"hello")]),
        envelope(&[(GRANT, &grant)]),
        envelope(&[(TEXT, b"hello"), (GRANT, &grant)]),
        from_hex(FROZEN_VECTOR),
    ];
    // pigeon-guards: allow(non-security-random): deterministic input generator of a property test; its values have no security role
    let mut random = XorShift(0x9E37_79B9_7F4A_7C15);
    let mut accepted = 0_usize;
    let mut check = |bytes: &[u8]| {
        if let Ok(layout) = locate(bytes) {
            assert_eq!(rebuilt(bytes, &layout), bytes, "one value, one encoding");
            accepted += 1;
        }
    };
    for seed in &seeds {
        check(seed);
        for _ in 0..4000 {
            let mut bytes = seed.clone();
            let at = random.below(bytes.len());
            bytes[at] = random.byte();
            check(&bytes);
            bytes.truncate(random.below(bytes.len() + 1));
            check(&bytes);
        }
    }
    for _ in 0..4000 {
        let length = random.below(40);
        let mut bytes: Vec<u8> = (0..length).map(|_| random.byte()).collect();
        if let Some(first) = bytes.first_mut() {
            *first = ENVELOPE_VERSION;
        }
        check(&bytes);
    }
    assert!(
        accepted > 1000,
        "the mutations must reach the accepting path: {accepted}"
    );
}
