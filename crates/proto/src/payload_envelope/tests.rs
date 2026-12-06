// SPDX-License-Identifier: AGPL-3.0-only
//! The envelope on real bytes: every refusal of the canonical form, the size
//! limit on both sides, and the one-encoding property. No cryptography is
//! involved.

use super::{
    ENTRY_HEADER_BYTES, ENVELOPE_VERSION, EnvelopeLayout, MAX_ENVELOPE_BYTES,
    MAX_OWN_GRANT_BATCH_BODY_BYTES, MAX_TEXT_BODY_BYTES, MAX_WRITE_GRANT_BODY_BYTES,
    PayloadEnvelopeError, PayloadKind, RESERVED_PAYLOAD_KINDS, check_plan, entry_header,
};

const TEXT: u8 = 0x01;
const GRANT: u8 = 0x0C;
const BATCH: u8 = 0x0D;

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
/// `hello`, and a write grant entry whose 77-byte body has the shape of a
/// grant record (version 1, network id `abc`, 32 bytes of `0x11`, 32 bytes of
/// `0x22`, the counter 1). Changing a byte of it is a new envelope version.
const FROZEN_VECTOR: &str = concat!(
    "01",
    "01",
    "00000005",
    "68656c6c6f",
    "0c",
    "0000004d",
    "0103616263",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "0000000000000001",
);

/// Frozen vector (ADR 0012 row V21, spec §3.8.11): the version and the one
/// entry of kind `0x0D`, whose 144-byte body is a one-entry grant batch (batch
/// version 1, count 1, the account `0xAA` x 32, the key hash `0xBB` x 32, then
/// the grant record of the vector above). Changing a byte of it is a new
/// envelope version.
const ONE_ENTRY_BATCH_VECTOR: &str = concat!(
    "01",
    "0d",
    "00000090",
    "01",
    "0001",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "0103616263",
    "1111111111111111111111111111111111111111111111111111111111111111",
    "2222222222222222222222222222222222222222222222222222222222222222",
    "0000000000000001",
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
    assert_eq!(bytes.len(), 93);
    let layout = locate(&bytes).unwrap();
    assert_eq!(layout.range(PayloadKind::Text), Some(&(6..11)));
    assert_eq!(layout.range(PayloadKind::WriteGrant), Some(&(16..93)));
    assert_eq!(layout.body(PayloadKind::Text, &bytes), Some(&b"hello"[..]));
    let grant = layout.body(PayloadKind::WriteGrant, &bytes).unwrap();
    assert_eq!(&grant[..5], &[0x01, 0x03, b'a', b'b', b'c']);
}

#[test]
fn the_frozen_one_entry_batch_vector_decodes_to_its_entry() {
    let bytes = from_hex(ONE_ENTRY_BATCH_VECTOR);
    assert_eq!(bytes.len(), 150);
    let layout = locate(&bytes).unwrap();
    assert_eq!(layout.range(PayloadKind::OwnGrantBatch), Some(&(6..150)));
    assert_eq!(layout.range(PayloadKind::Text), None);
    assert_eq!(layout.range(PayloadKind::WriteGrant), None);
    assert!(layout.is_only(PayloadKind::OwnGrantBatch));
    let body = layout.body(PayloadKind::OwnGrantBatch, &bytes).unwrap();
    assert_eq!(&body[..3], &[0x01, 0x00, 0x01]);
    assert_eq!(body.len(), 3 + 32 + 32 + 77);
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
    // The cap is the whole room of the envelope, as for a text.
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
    for kind in [0x0E, 0x05, 0xFF] {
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
    let body = body_of(MAX_TEXT_BODY_BYTES);
    let bytes = envelope(&[(TEXT, &body)]);
    assert_eq!(bytes.len(), 258_032);
    let layout = locate(&bytes).unwrap();
    assert_eq!(
        layout.body(PayloadKind::Text, &bytes).map(<[u8]>::len),
        Some(258_026)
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
    assert_eq!(body.len(), 330);
    assert_eq!(
        refusal(&envelope(&[(GRANT, &body)])),
        PayloadEnvelopeError::BodyTooLarge
    );
}

#[test]
fn a_body_over_its_cap_is_refused_before_the_bytes_are_checked() {
    // The bytes are missing too: the cap decides first, so no length of the
    // network reaches an offset sum.
    for declared in [330_u32, u32::MAX] {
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
        check_plan(&[(PayloadKind::Text, MAX_TEXT_BODY_BYTES)]),
        Ok(MAX_ENVELOPE_BYTES)
    );
    assert_eq!(
        check_plan(&[
            (PayloadKind::Text, MAX_TEXT_BODY_BYTES - 5),
            (PayloadKind::WriteGrant, 100),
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
        entry_header(PayloadKind::WriteGrant, 329),
        Ok([GRANT, 0, 0, 1, 0x49])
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
    assert_eq!(with_a_kind, vec![TEXT, GRANT, BATCH]);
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
