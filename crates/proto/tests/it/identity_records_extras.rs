// SPDX-License-Identifier: AGPL-3.0-only
//! The `format`, `capabilities` and `extensions` of `IdentityDoc`, `DeviceList`
//! and `Profile` through the public API (spec §3.10.1 and §3.10.3, ADR 0011
//! §2.2): every rule both ways and for each record kind. Key and signature
//! fields hold arbitrary bytes here; the real signatures over the extras are
//! tested in `pigeon-crypto` (`tests/it/identity_records_extras.rs`).
//!
//! Non-canonical inputs are a canonical encoding with hand-written fields
//! appended: the three new fields have the highest field numbers of their
//! record, so an appended field stays in field order and only its own
//! spelling is wrong (`a_hand_appended_canonical_field_decodes` is the control).

use prost::Message as _;

use pigeon_proto::identity_records::{
    AVATAR_THUMBNAIL_HEIGHT, AVATAR_THUMBNAIL_WIDTH, BANNER_THUMBNAIL_HEIGHT,
    BANNER_THUMBNAIL_WIDTH, DEVICE_LIST_DOMAIN, DeviceEntry, DeviceList, DeviceState, Extension,
    IDENTITY_DOC_DOMAIN, IdentityDoc, IdentityRecordFields, ImageFormat, ImageReference,
    MAX_AVATAR_ORIGINAL_BYTES, MAX_AVATAR_ORIGINAL_HEIGHT, MAX_AVATAR_ORIGINAL_WIDTH,
    MAX_AVATAR_THUMBNAIL_BYTES, MAX_BANNER_ORIGINAL_BYTES, MAX_BANNER_ORIGINAL_HEIGHT,
    MAX_BANNER_ORIGINAL_WIDTH, MAX_BANNER_THUMBNAIL_BYTES, MAX_BIO_CHARS, MAX_CAPABILITIES,
    MAX_DEVICE_ENTRIES, MAX_DISPLAY_NAME_BYTES, MAX_EXTENSION_BYTES, MAX_EXTENSIONS,
    MAX_NETWORK_ID_BYTES, MAX_NETWORKS, MAX_RECORD_BYTES, NetworkId, PROFILE_DOMAIN, Profile,
    RECORD_FORMAT, RETIRED_DEVICE_LIST_DOMAIN, RETIRED_IDENTITY_DOC_DOMAIN, RETIRED_PROFILE_DOMAIN,
    RecordEncodingError, RecordExtras, RecordField, RecordSignature, Signed, Thumbnail, wire,
};

/// A byte that is no protobuf at all (field number zero): protobuf reports
/// `Malformed` on it only after it has read every field before it.
const UNREADABLE: u8 = 0x00;
/// An extension type that no registry knows (the registries are empty).
const UNKNOWN_TYPE: u32 = 5;

/// The three record kinds; every rule below holds for each of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    IdentityDoc,
    DeviceList,
    Profile,
}

const KINDS: [Kind; 3] = [Kind::IdentityDoc, Kind::DeviceList, Kind::Profile];

impl Kind {
    /// Field number of `format`; `capabilities` and `extensions` follow it,
    /// after the two signature fields (`identity.proto`).
    const fn format_field(self) -> u8 {
        match self {
            Self::IdentityDoc => 8,
            Self::DeviceList => 6,
            Self::Profile => 10,
        }
    }

    const fn format_tag(self) -> u8 {
        self.format_field() << 3
    }

    const fn capabilities_tag(self) -> u8 {
        ((self.format_field() + 1) << 3) | 2
    }

    /// The tag of one capability written unpacked (wire type 0).
    const fn unpacked_capability_tag(self) -> u8 {
        (self.format_field() + 1) << 3
    }

    const fn extensions_tag(self) -> u8 {
        ((self.format_field() + 2) << 3) | 2
    }

    /// The signing domain, written out (ADR 0011 §2.2).
    fn domain(self) -> &'static [u8] {
        match self {
            Self::IdentityDoc => b"pigeon.identity-doc.v2",
            Self::DeviceList => b"pigeon.device-list.v2",
            Self::Profile => b"pigeon.profile.v2",
        }
    }

    /// The canonical protobuf encoding of this kind's sample record with the
    /// given new fields (encoded by prost from the generated messages).
    fn wire(
        self,
        format: u32,
        capabilities: Vec<u32>,
        extensions: Vec<wire::Extension>,
    ) -> Vec<u8> {
        match self {
            Self::IdentityDoc => wire::IdentityDoc {
                account_id: vec![0xa1; 32],
                version: 7,
                identity_public_key: vec![0x05; 33],
                identity_pq_public_key: vec![0xb2; 2592],
                network_ids: vec![b"family".to_vec(), b"public".to_vec()],
                classical_signature: vec![0xc1; 64],
                post_quantum_signature: vec![0xd2; 4627],
                format,
                capabilities,
                extensions,
            }
            .encode_to_vec(),
            Self::DeviceList => wire::DeviceList {
                account_id: vec![0xa1; 32],
                version: 3,
                devices: vec![
                    wire::DeviceEntry {
                        auth_public_key: device_key(0x10).to_vec(),
                        device_id: 1,
                        revoked: false,
                        added_at: 1,
                    },
                    wire::DeviceEntry {
                        auth_public_key: device_key(0x20).to_vec(),
                        device_id: 1,
                        revoked: true,
                        added_at: 1,
                    },
                ],
                classical_signature: vec![0xc1; 64],
                post_quantum_signature: vec![0xd2; 4627],
                format,
                capabilities,
                extensions,
                floor: 0,
                compacted_count: 0,
            }
            .encode_to_vec(),
            Self::Profile => wire::Profile {
                account_id: vec![0xa1; 32],
                version: 2,
                display_name: "Alice".to_owned(),
                bio: String::new(),
                avatar_thumbnail: None,
                banner_thumbnail: None,
                avatar_original: None,
                banner_original: None,
                classical_signature: vec![0xc1; 64],
                post_quantum_signature: vec![0xd2; 4627],
                format,
                capabilities,
                extensions,
            }
            .encode_to_vec(),
        }
    }

    /// The crate's decoder of this kind; on success, the decoded extras.
    fn decode(self, bytes: &[u8]) -> Result<RecordExtras, RecordEncodingError> {
        match self {
            Self::IdentityDoc => {
                Signed::<IdentityDoc>::decode(bytes).map(|signed| signed.fields.extras)
            }
            Self::DeviceList => {
                Signed::<DeviceList>::decode(bytes).map(|signed| signed.fields.extras)
            }
            Self::Profile => Signed::<Profile>::decode(bytes).map(|signed| signed.fields.extras),
        }
    }

    /// Decodes `bytes` and encodes the result again.
    fn re_encoded(self, bytes: &[u8]) -> Vec<u8> {
        let encoded = match self {
            Self::IdentityDoc => Signed::<IdentityDoc>::decode(bytes)
                .expect("decodes")
                .encode(),
            Self::DeviceList => Signed::<DeviceList>::decode(bytes)
                .expect("decodes")
                .encode(),
            Self::Profile => Signed::<Profile>::decode(bytes).expect("decodes").encode(),
        };
        encoded.expect("encodes")
    }

    /// The signed message rebuilt from the decoded values of `bytes`.
    fn signed_message_of(self, bytes: &[u8]) -> Vec<u8> {
        let message = match self {
            Self::IdentityDoc => Signed::<IdentityDoc>::decode(bytes)
                .expect("decodes")
                .fields
                .signed_message(),
            Self::DeviceList => Signed::<DeviceList>::decode(bytes)
                .expect("decodes")
                .fields
                .signed_message(),
            Self::Profile => Signed::<Profile>::decode(bytes)
                .expect("decodes")
                .fields
                .signed_message(),
        };
        message.expect("valid values")
    }

    /// `validate`, `signed_message` and `Signed::encode` of this kind's
    /// sample values carrying `extras`.
    fn value_results(self, extras: RecordExtras) -> [Result<(), RecordEncodingError>; 3] {
        match self {
            Self::IdentityDoc => results(&identity_doc(extras), Signed::<IdentityDoc>::encode),
            Self::DeviceList => results(&device_list(extras), Signed::<DeviceList>::encode),
            Self::Profile => results(&profile(extras), Signed::<Profile>::encode),
        }
    }

    /// The signed message of this kind's sample values carrying `extras`.
    fn signed_message_with(self, extras: RecordExtras) -> Vec<u8> {
        let message = match self {
            Self::IdentityDoc => identity_doc(extras).signed_message(),
            Self::DeviceList => device_list(extras).signed_message(),
            Self::Profile => profile(extras).signed_message(),
        };
        message.expect("valid values")
    }

    /// The encoding of this kind's sample values carrying `extras`.
    fn encoded_with(self, extras: RecordExtras) -> Vec<u8> {
        let encoded = match self {
            Self::IdentityDoc => signed(identity_doc(extras)).encode(),
            Self::DeviceList => signed(device_list(extras)).encode(),
            Self::Profile => signed(profile(extras)).encode(),
        };
        encoded.expect("encodes")
    }
}

fn results<F: IdentityRecordFields + Clone>(
    fields: &F,
    encode: fn(&Signed<F>) -> Result<Vec<u8>, RecordEncodingError>,
) -> [Result<(), RecordEncodingError>; 3] {
    [
        fields.validate(),
        fields.signed_message().map(drop),
        encode(&signed(fields.clone())).map(drop),
    ]
}

fn signature() -> RecordSignature {
    RecordSignature::new([0xc1; 64], Box::new([0xd2; 4627]))
}

fn signed<F>(fields: F) -> Signed<F> {
    Signed {
        fields,
        signature: signature(),
    }
}

fn device_key(byte: u8) -> [u8; 33] {
    let mut key = [0x05; 33];
    key[1] = byte;
    key
}

fn network(bytes: &[u8]) -> NetworkId {
    NetworkId::new(bytes.to_vec()).expect("valid network id")
}

/// The values of `Kind::wire` for `IdentityDoc`.
fn identity_doc(extras: RecordExtras) -> IdentityDoc {
    IdentityDoc {
        account_id: [0xa1; 32],
        version: 7,
        identity_public_key: [0x05; 33],
        identity_pq_public_key: Box::new([0xb2; 2592]),
        network_ids: vec![network(b"family"), network(b"public")],
        extras,
    }
}

/// The values of `Kind::wire` for `DeviceList`.
fn device_list(extras: RecordExtras) -> DeviceList {
    DeviceList {
        account_id: [0xa1; 32],
        version: 3,
        floor: 0,
        compacted_count: 0,
        devices: vec![
            DeviceEntry {
                auth_public_key: device_key(0x10),
                device_id: 1,
                state: DeviceState::Listed,
                added_at: 1,
            },
            DeviceEntry {
                auth_public_key: device_key(0x20),
                device_id: 1,
                state: DeviceState::Revoked,
                added_at: 1,
            },
        ],
        extras,
    }
}

/// The values of `Kind::wire` for `Profile`.
fn profile(extras: RecordExtras) -> Profile {
    Profile {
        account_id: [0xa1; 32],
        version: 2,
        display_name: "Alice".to_owned(),
        bio: String::new(),
        avatar_thumbnail: None,
        banner_thumbnail: None,
        avatar_original: None,
        banner_original: None,
        extras,
    }
}

fn extension(extension_type: u32, critical: bool, value: &[u8]) -> Extension {
    Extension::new(extension_type, critical, value.to_vec()).expect("valid extension")
}

fn wire_extension(extension_type: u32, critical: bool, value: &[u8]) -> wire::Extension {
    wire::Extension {
        r#type: extension_type,
        critical,
        value: value.to_vec(),
    }
}

/// Capability ids `1..=count`.
fn capabilities(count: usize) -> Vec<u32> {
    (1..=count)
        .map(|id| u32::try_from(id).expect("small"))
        .collect()
}

/// Non-critical extensions of types `1..`, one per length in `value_lengths`.
fn wire_extensions(value_lengths: &[usize]) -> Vec<wire::Extension> {
    value_lengths
        .iter()
        .zip(1_u32..)
        .map(|(length, extension_type)| wire_extension(extension_type, false, &vec![0xee; *length]))
        .collect()
}

/// The same extensions as values.
fn extensions(value_lengths: &[usize]) -> Vec<Extension> {
    value_lengths
        .iter()
        .zip(1_u32..)
        .map(|(length, extension_type)| extension(extension_type, false, &vec![0xee; *length]))
        .collect()
}

const SAMPLE_CAPABILITIES: [u32; 2] = [3, 0x0102_0304];
const SAMPLE_VALUE: &[u8] = b"op\x00\xff";
const SAMPLE_SECOND_TYPE: u32 = 0x0a0b_0c0d;

/// Two unknown capabilities and two unknown non-critical extensions, the
/// second with an empty value.
fn sample_extras() -> RecordExtras {
    RecordExtras::new(
        SAMPLE_CAPABILITIES.to_vec(),
        vec![
            extension(UNKNOWN_TYPE, false, SAMPLE_VALUE),
            extension(SAMPLE_SECOND_TYPE, false, b""),
        ],
    )
    .expect("valid extras")
}

fn sample_wire(kind: Kind) -> Vec<u8> {
    kind.wire(
        RECORD_FORMAT,
        SAMPLE_CAPABILITIES.to_vec(),
        vec![
            wire_extension(UNKNOWN_TYPE, false, SAMPLE_VALUE),
            wire_extension(SAMPLE_SECOND_TYPE, false, b""),
        ],
    )
}

/// The layout tail of no capability and no extension: two zero counts.
const EMPTY_TAIL: &[u8] = &[0x00, 0x00];
/// The layout tail of `sample_extras` (ADR 0011 §2.2): `u8` count and
/// big-endian `u32` ids, then `u8` count and per extension `u32` type, flag
/// byte, `u16` length and value.
const SAMPLE_TAIL: &[u8] = &[
    0x02, 0x00, 0x00, 0x00, 0x03, 0x01, 0x02, 0x03, 0x04, //
    0x02, //
    0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x04, b'o', b'p', 0x00, 0xff, //
    0x0a, 0x0b, 0x0c, 0x0d, 0x00, 0x00, 0x00,
];

/// `domain || layout` of the kind's sample values, written out byte by byte
/// from ADR 0011 §2.2, ending with `extras_tail`.
fn expected_message(kind: Kind, extras_tail: &[u8]) -> Vec<u8> {
    let mut message = kind.domain().to_vec();
    message.extend_from_slice(&[0xa1; 32]);
    match kind {
        Kind::IdentityDoc => {
            message.extend_from_slice(&7_u64.to_be_bytes());
            message.extend_from_slice(&[0x05; 33]);
            message.extend_from_slice(&[0xb2; 2592]);
            message.push(2);
            for id in [&b"family"[..], b"public"] {
                message.push(6);
                message.extend_from_slice(id);
            }
        }
        Kind::DeviceList => {
            message.extend_from_slice(&3_u64.to_be_bytes());
            // No checkpoint: floor 0, compacted count 0.
            message.extend_from_slice(&0_u64.to_be_bytes());
            message.extend_from_slice(&0_u32.to_be_bytes());
            message.extend_from_slice(&2_u16.to_be_bytes());
            message.extend_from_slice(&device_key(0x10));
            message.extend_from_slice(&[0x01, 0x01]);
            message.extend_from_slice(&1_u64.to_be_bytes());
            message.extend_from_slice(&device_key(0x20));
            message.extend_from_slice(&[0x01, 0x02]);
            message.extend_from_slice(&1_u64.to_be_bytes());
        }
        Kind::Profile => {
            message.extend_from_slice(&2_u64.to_be_bytes());
            message.extend_from_slice(&5_u16.to_be_bytes());
            message.extend_from_slice(b"Alice");
            message.extend_from_slice(&0_u16.to_be_bytes()); // no bio
            message.extend_from_slice(&[0x00; 4]);
        }
    }
    message.extend_from_slice(extras_tail);
    message
}

/// The kind's canonical record without the three new fields (format 2
/// written when `with_format`), with `tail` appended.
fn appended(kind: Kind, with_format: bool, tail: &[u8]) -> Vec<u8> {
    let format = if with_format { RECORD_FORMAT } else { 0 };
    let mut bytes = kind.wire(format, Vec::new(), Vec::new());
    bytes.extend_from_slice(tail);
    bytes
}

// ------------------------------------------------------------ format and domains

#[test]
fn the_records_are_signed_under_the_v2_domains_and_the_v1_strings_are_retired() {
    assert_eq!(RECORD_FORMAT, 2);
    assert_eq!(IDENTITY_DOC_DOMAIN.as_bytes(), Kind::IdentityDoc.domain());
    assert_eq!(DEVICE_LIST_DOMAIN.as_bytes(), Kind::DeviceList.domain());
    assert_eq!(PROFILE_DOMAIN.as_bytes(), Kind::Profile.domain());
    assert_eq!(
        <IdentityDoc as IdentityRecordFields>::DOMAIN.as_bytes(),
        IDENTITY_DOC_DOMAIN.as_bytes()
    );
    assert_eq!(
        <DeviceList as IdentityRecordFields>::DOMAIN.as_bytes(),
        DEVICE_LIST_DOMAIN.as_bytes()
    );
    assert_eq!(
        <Profile as IdentityRecordFields>::DOMAIN.as_bytes(),
        PROFILE_DOMAIN.as_bytes()
    );
    assert_eq!(
        RETIRED_IDENTITY_DOC_DOMAIN.as_bytes(),
        &b"pigeon.identity-doc.v1"[..]
    );
    assert_eq!(
        RETIRED_DEVICE_LIST_DOMAIN.as_bytes(),
        &b"pigeon.device-list.v1"[..]
    );
    assert_eq!(RETIRED_PROFILE_DOMAIN.as_bytes(), &b"pigeon.profile.v1"[..]);
}

#[test]
fn every_format_but_two_is_refused() {
    for kind in KINDS {
        for format in [0, 1, 3, u32::MAX] {
            let bytes = kind.wire(format, Vec::new(), Vec::new());
            assert_eq!(
                kind.decode(&bytes),
                Err(RecordEncodingError::UnknownFormat(format)),
                "{kind:?} format {format}"
            );
        }
        let current = kind.wire(RECORD_FORMAT, Vec::new(), Vec::new());
        assert_eq!(kind.decode(&current), Ok(RecordExtras::empty()), "{kind:?}");
    }
}

/// Spec §3.10.1 step 2: the format is refused right after the canonical
/// check, before every structural rule. The record has a one-byte account
/// id, a zero capability and an unknown critical extension; only the format
/// is reported.
#[test]
fn the_format_is_refused_before_any_structural_check() {
    for kind in KINDS {
        let bytes = [
            0x0a,
            0x01,
            0xa1,
            kind.format_tag(),
            0x03,
            kind.capabilities_tag(),
            0x01,
            0x00,
            kind.extensions_tag(),
            0x04,
            0x08,
            0x05,
            0x10,
            0x01,
        ];
        assert_eq!(
            kind.decode(&bytes),
            Err(RecordEncodingError::UnknownFormat(3)),
            "{kind:?}"
        );
    }
}

#[test]
fn the_new_fields_have_their_agreed_field_numbers() {
    for kind in KINDS {
        let format_only = kind.wire(RECORD_FORMAT, Vec::new(), Vec::new());
        assert!(
            format_only.ends_with(&[kind.format_tag(), 0x02]),
            "{kind:?}"
        );
        let with_capability = kind.wire(RECORD_FORMAT, vec![5], Vec::new());
        assert!(
            with_capability.ends_with(&[
                kind.format_tag(),
                0x02,
                kind.capabilities_tag(),
                0x01,
                0x05
            ]),
            "{kind:?}"
        );
        let with_extension = kind.wire(
            RECORD_FORMAT,
            Vec::new(),
            vec![wire_extension(9, true, b"v")],
        );
        assert!(
            with_extension.ends_with(&[
                kind.format_tag(),
                0x02,
                kind.extensions_tag(),
                0x07,
                0x08,
                0x09,
                0x10,
                0x01,
                0x1a,
                0x01,
                b'v'
            ]),
            "{kind:?}"
        );
    }
}

#[test]
fn the_encoder_writes_format_two_and_the_extras() {
    for kind in KINDS {
        assert_eq!(
            kind.encoded_with(sample_extras()),
            sample_wire(kind),
            "{kind:?}"
        );
        assert_eq!(
            kind.encoded_with(RecordExtras::empty()),
            kind.wire(RECORD_FORMAT, Vec::new(), Vec::new()),
            "{kind:?}"
        );
    }
}

// ------------------------------------------------------------ critical and non-critical

#[test]
fn an_unknown_non_critical_extension_is_kept_and_re_encodes_byte_exact() {
    for kind in KINDS {
        let bytes = sample_wire(kind);
        assert_eq!(kind.decode(&bytes), Ok(sample_extras()), "{kind:?}");
        assert_eq!(kind.re_encoded(&bytes), bytes, "{kind:?}");
        assert_eq!(
            kind.signed_message_of(&bytes),
            expected_message(kind, SAMPLE_TAIL),
            "{kind:?}: the signed message carries the extension"
        );
    }
}

#[test]
fn the_extras_accessors_return_the_received_values() {
    let extras = Kind::Profile
        .decode(&sample_wire(Kind::Profile))
        .expect("decodes");
    assert_eq!(extras.capabilities(), &SAMPLE_CAPABILITIES[..]);
    let [first, second] = extras.extensions() else {
        panic!("two extensions");
    };
    assert_eq!(
        (first.extension_type(), first.is_critical(), first.value()),
        (UNKNOWN_TYPE, false, SAMPLE_VALUE)
    );
    assert_eq!(
        (
            second.extension_type(),
            second.is_critical(),
            second.value()
        ),
        (SAMPLE_SECOND_TYPE, false, &b""[..])
    );
}

#[test]
fn an_unknown_critical_extension_is_refused_at_decode() {
    let refused = Err(RecordEncodingError::UnknownCriticalExtension(UNKNOWN_TYPE));
    for kind in KINDS {
        let alone = kind.wire(
            RECORD_FORMAT,
            Vec::new(),
            vec![wire_extension(UNKNOWN_TYPE, true, b"x")],
        );
        assert_eq!(kind.decode(&alone), refused, "{kind:?}");
        let after_a_non_critical = kind.wire(
            RECORD_FORMAT,
            vec![1],
            vec![
                wire_extension(1, false, b""),
                wire_extension(UNKNOWN_TYPE, true, b""),
            ],
        );
        assert_eq!(kind.decode(&after_a_non_critical), refused, "{kind:?}");
    }
}

/// The same extension, not marked critical, passes: only the flag refuses.
#[test]
fn the_same_extension_not_marked_critical_is_accepted_at_decode() {
    for kind in KINDS {
        let bytes = kind.wire(
            RECORD_FORMAT,
            Vec::new(),
            vec![wire_extension(UNKNOWN_TYPE, false, b"x")],
        );
        let extras = kind.decode(&bytes).expect("accepted");
        assert_eq!(
            extras.extensions(),
            &[extension(UNKNOWN_TYPE, false, b"x")][..],
            "{kind:?}"
        );
    }
}

/// The extras constructor knows no record kind, so it accepts the flag; each
/// record's own rules refuse it, so no writer signs or encodes it.
#[test]
fn an_unknown_critical_extension_is_refused_by_validate_signed_message_and_encode() {
    let extras = RecordExtras::new(Vec::new(), vec![extension(UNKNOWN_TYPE, true, b"x")])
        .expect("the kind-free rules hold");
    for kind in KINDS {
        for result in kind.value_results(extras.clone()) {
            assert_eq!(
                result,
                Err(RecordEncodingError::UnknownCriticalExtension(UNKNOWN_TYPE)),
                "{kind:?}"
            );
        }
    }
}

#[test]
fn an_unknown_non_critical_extension_passes_validate_signed_message_and_encode() {
    for kind in KINDS {
        for result in kind.value_results(sample_extras()) {
            assert_eq!(result, Ok(()), "{kind:?}");
        }
    }
}

// ------------------------------------------------------------ layout

#[test]
fn the_signed_message_ends_with_the_extras_tail_byte_for_byte() {
    for kind in KINDS {
        assert_eq!(
            kind.signed_message_with(RecordExtras::empty()),
            expected_message(kind, EMPTY_TAIL),
            "{kind:?}"
        );
        assert_eq!(
            kind.signed_message_with(sample_extras()),
            expected_message(kind, SAMPLE_TAIL),
            "{kind:?}"
        );
    }
}

/// Every part of the extras is inside the signed bytes, with no two extras
/// spelling the same message (a capability against an extension of the same
/// number included).
#[test]
fn every_part_of_the_extras_changes_the_signed_message() {
    let variants = [
        RecordExtras::empty(),
        sample_extras(),
        RecordExtras::new(vec![4, 0x0102_0304], sample_extras().extensions().to_vec())
            .expect("valid"),
        RecordExtras::new(vec![3], sample_extras().extensions().to_vec()).expect("valid"),
        RecordExtras::new(
            SAMPLE_CAPABILITIES.to_vec(),
            vec![
                extension(6, false, SAMPLE_VALUE),
                extension(SAMPLE_SECOND_TYPE, false, b""),
            ],
        )
        .expect("valid"),
        RecordExtras::new(
            SAMPLE_CAPABILITIES.to_vec(),
            vec![
                extension(UNKNOWN_TYPE, false, b"oq\x00\xff"),
                extension(SAMPLE_SECOND_TYPE, false, b""),
            ],
        )
        .expect("valid"),
        RecordExtras::new(
            SAMPLE_CAPABILITIES.to_vec(),
            vec![
                extension(UNKNOWN_TYPE, false, b"op\x00\xff\x00"),
                extension(SAMPLE_SECOND_TYPE, false, b""),
            ],
        )
        .expect("valid"),
        RecordExtras::new(
            SAMPLE_CAPABILITIES.to_vec(),
            vec![extension(UNKNOWN_TYPE, false, SAMPLE_VALUE)],
        )
        .expect("valid"),
        RecordExtras::new(vec![9], Vec::new()).expect("valid"),
        RecordExtras::new(Vec::new(), vec![extension(9, false, b"")]).expect("valid"),
    ];
    for kind in KINDS {
        let messages: std::collections::BTreeSet<Vec<u8>> = variants
            .iter()
            .map(|extras| kind.signed_message_with(extras.clone()))
            .collect();
        assert_eq!(messages.len(), variants.len(), "{kind:?}");
    }
}

// ------------------------------------------------------------ order, duplicates, zero

#[test]
fn extensions_out_of_type_order_are_refused() {
    let refused = Err(RecordEncodingError::NotInCanonicalOrder {
        field: RecordField::Extensions,
    });
    for kind in KINDS {
        let bytes = kind.wire(
            RECORD_FORMAT,
            Vec::new(),
            vec![wire_extension(6, false, b""), wire_extension(5, false, b"")],
        );
        assert_eq!(kind.decode(&bytes).map(drop), refused, "{kind:?}");
    }
    assert_eq!(
        RecordExtras::new(
            Vec::new(),
            vec![extension(6, false, b""), extension(5, false, b"")]
        )
        .map(drop),
        refused
    );
}

#[test]
fn a_duplicate_extension_type_is_refused() {
    let refused = Err(RecordEncodingError::NotInCanonicalOrder {
        field: RecordField::Extensions,
    });
    for kind in KINDS {
        let bytes = kind.wire(
            RECORD_FORMAT,
            Vec::new(),
            vec![
                wire_extension(5, false, b"a"),
                wire_extension(5, false, b"b"),
            ],
        );
        assert_eq!(kind.decode(&bytes).map(drop), refused, "{kind:?}");
    }
    assert_eq!(
        RecordExtras::new(
            Vec::new(),
            vec![extension(5, false, b"a"), extension(5, false, b"b")]
        )
        .map(drop),
        refused
    );
}

#[test]
fn extension_type_zero_is_refused() {
    let refused = Err(RecordEncodingError::ZeroIdentifier {
        field: RecordField::Extensions,
    });
    for kind in KINDS {
        let bytes = kind.wire(
            RECORD_FORMAT,
            Vec::new(),
            vec![wire_extension(0, false, b"a")],
        );
        assert_eq!(kind.decode(&bytes).map(drop), refused, "{kind:?}");
    }
    assert_eq!(Extension::new(0, false, b"a".to_vec()).map(drop), refused);
}

#[test]
fn capabilities_out_of_order_or_duplicated_are_refused() {
    let refused = Err(RecordEncodingError::NotInCanonicalOrder {
        field: RecordField::Capabilities,
    });
    for list in [vec![2, 1], vec![1, 1], vec![1, 3, 2]] {
        for kind in KINDS {
            let bytes = kind.wire(RECORD_FORMAT, list.clone(), Vec::new());
            assert_eq!(kind.decode(&bytes).map(drop), refused, "{kind:?} {list:?}");
        }
        assert_eq!(
            RecordExtras::new(list.clone(), Vec::new()).map(drop),
            refused,
            "{list:?}"
        );
    }
}

#[test]
fn capability_zero_is_refused() {
    let refused = Err(RecordEncodingError::ZeroIdentifier {
        field: RecordField::Capabilities,
    });
    for list in [vec![0], vec![0, 1]] {
        for kind in KINDS {
            let bytes = kind.wire(RECORD_FORMAT, list.clone(), Vec::new());
            assert_eq!(kind.decode(&bytes).map(drop), refused, "{kind:?} {list:?}");
        }
        assert_eq!(
            RecordExtras::new(list.clone(), Vec::new()).map(drop),
            refused,
            "{list:?}"
        );
    }
}

#[test]
fn an_unknown_capability_is_accepted_and_kept() {
    for kind in KINDS {
        let bytes = kind.wire(RECORD_FORMAT, vec![1, u32::MAX], Vec::new());
        let extras = kind.decode(&bytes).expect("accepted");
        assert_eq!(extras.capabilities(), &[1, u32::MAX][..], "{kind:?}");
        assert_eq!(kind.re_encoded(&bytes), bytes, "{kind:?}");
    }
}

// ------------------------------------------------------------ caps

#[test]
fn the_caps_are_the_spec_values() {
    assert_eq!(MAX_CAPABILITIES, 32);
    assert_eq!(MAX_EXTENSIONS, 8);
    assert_eq!(MAX_EXTENSION_BYTES, 4096);
}

#[test]
fn capabilities_at_and_one_below_the_cap_pass_and_one_above_is_refused() {
    let refused = Err(RecordEncodingError::TooManyEntries {
        field: RecordField::Capabilities,
        count: MAX_CAPABILITIES + 1,
        max: MAX_CAPABILITIES,
    });
    for kind in KINDS {
        for count in [MAX_CAPABILITIES - 1, MAX_CAPABILITIES] {
            let bytes = kind.wire(RECORD_FORMAT, capabilities(count), Vec::new());
            assert_eq!(
                kind.decode(&bytes)
                    .map(|extras| extras.capabilities().len()),
                Ok(count),
                "{kind:?}"
            );
        }
        let above = kind.wire(
            RECORD_FORMAT,
            capabilities(MAX_CAPABILITIES + 1),
            Vec::new(),
        );
        assert_eq!(kind.decode(&above).map(drop), refused, "{kind:?}");
    }
    assert!(RecordExtras::new(capabilities(MAX_CAPABILITIES), Vec::new()).is_ok());
    assert_eq!(
        RecordExtras::new(capabilities(MAX_CAPABILITIES + 1), Vec::new()).map(drop),
        refused
    );
}

#[test]
fn extensions_at_and_one_below_the_cap_pass_and_one_above_is_refused() {
    let refused = Err(RecordEncodingError::TooManyEntries {
        field: RecordField::Extensions,
        count: MAX_EXTENSIONS + 1,
        max: MAX_EXTENSIONS,
    });
    for kind in KINDS {
        for count in [MAX_EXTENSIONS - 1, MAX_EXTENSIONS] {
            let bytes = kind.wire(RECORD_FORMAT, Vec::new(), wire_extensions(&vec![1; count]));
            assert_eq!(
                kind.decode(&bytes).map(|extras| extras.extensions().len()),
                Ok(count),
                "{kind:?}"
            );
        }
        let above = kind.wire(
            RECORD_FORMAT,
            Vec::new(),
            wire_extensions(&[1; MAX_EXTENSIONS + 1]),
        );
        assert_eq!(kind.decode(&above).map(drop), refused, "{kind:?}");
    }
    assert!(RecordExtras::new(Vec::new(), extensions(&[1; MAX_EXTENSIONS])).is_ok());
    assert_eq!(
        RecordExtras::new(Vec::new(), extensions(&[1; MAX_EXTENSIONS + 1])).map(drop),
        refused
    );
}

/// The cap is on the sum of the value bytes of a record: spread over every
/// extension, and in one value alone.
#[test]
fn extension_value_bytes_at_and_one_below_the_cap_pass_and_one_above_is_refused() {
    let share = MAX_EXTENSION_BYTES / MAX_EXTENSIONS;
    let at_cap = [share; MAX_EXTENSIONS];
    let mut below = at_cap;
    below[MAX_EXTENSIONS - 1] -= 1;
    let mut above = at_cap;
    above[MAX_EXTENSIONS - 1] += 1;
    let refused = Err(RecordEncodingError::ExtensionBytesTooLong {
        len: MAX_EXTENSION_BYTES + 1,
        max: MAX_EXTENSION_BYTES,
    });
    for kind in KINDS {
        for lengths in [
            &at_cap[..],
            &below[..],
            &[MAX_EXTENSION_BYTES][..],
            &[MAX_EXTENSION_BYTES - 1][..],
        ] {
            let bytes = kind.wire(RECORD_FORMAT, Vec::new(), wire_extensions(lengths));
            assert!(kind.decode(&bytes).is_ok(), "{kind:?} {lengths:?}");
        }
        for lengths in [&above[..], &[MAX_EXTENSION_BYTES + 1][..]] {
            let bytes = kind.wire(RECORD_FORMAT, Vec::new(), wire_extensions(lengths));
            assert_eq!(
                kind.decode(&bytes).map(drop),
                refused,
                "{kind:?} {lengths:?}"
            );
        }
    }
    assert!(RecordExtras::new(Vec::new(), extensions(&at_cap)).is_ok());
    assert_eq!(
        RecordExtras::new(Vec::new(), extensions(&above)).map(drop),
        refused
    );
    assert!(Extension::new(1, false, vec![0xee; MAX_EXTENSION_BYTES]).is_ok());
    assert_eq!(
        Extension::new(1, false, vec![0xee; MAX_EXTENSION_BYTES + 1]).map(drop),
        refused
    );
}

/// Spec §3.10.1 step 1: the capabilities and the extensions are counted from
/// the bytes before protobuf collects them, as the network ids and devices
/// are. The unreadable byte after them would make protobuf answer
/// `Malformed`, so a count refusal is the walk's.
#[test]
fn capabilities_past_the_cap_are_refused_before_protobuf_collects_them() {
    let over = u8::try_from(MAX_CAPABILITIES + 1).expect("small");
    for kind in KINDS {
        let mut body = vec![kind.capabilities_tag(), over];
        body.extend(1..=over);
        body.push(UNREADABLE);
        assert_eq!(
            kind.decode(&body).map(drop),
            Err(RecordEncodingError::TooManyEntries {
                field: RecordField::Capabilities,
                count: MAX_CAPABILITIES + 1,
                max: MAX_CAPABILITIES,
            }),
            "{kind:?}"
        );
    }
}

#[test]
fn extensions_past_the_cap_are_refused_before_protobuf_collects_them() {
    for kind in KINDS {
        let mut body = Vec::new();
        for _ in 0..=MAX_EXTENSIONS {
            body.extend_from_slice(&[kind.extensions_tag(), 0x00]);
        }
        body.push(UNREADABLE);
        assert_eq!(
            kind.decode(&body).map(drop),
            Err(RecordEncodingError::TooManyEntries {
                field: RecordField::Extensions,
                count: MAX_EXTENSIONS + 1,
                max: MAX_EXTENSIONS,
            }),
            "{kind:?}"
        );
    }
}

/// Negative control of the two tests above: protobuf alone reads and keeps
/// every entry of the same bytes.
#[test]
fn protobuf_alone_collects_every_capability_and_extension_of_the_same_bytes() {
    let over = u8::try_from(MAX_CAPABILITIES + 1).expect("small");
    let mut packed = vec![Kind::IdentityDoc.capabilities_tag(), over];
    packed.extend(1..=over);
    let parsed = wire::IdentityDoc::decode(packed.as_slice()).expect("decodes");
    assert_eq!(parsed.capabilities.len(), MAX_CAPABILITIES + 1);

    let mut empty_entries = Vec::new();
    for _ in 0..=MAX_EXTENSIONS {
        empty_entries.extend_from_slice(&[Kind::IdentityDoc.extensions_tag(), 0x00]);
    }
    let parsed = wire::IdentityDoc::decode(empty_entries.as_slice()).expect("decodes");
    assert_eq!(parsed.extensions.len(), MAX_EXTENSIONS + 1);
}

/// A record with every field and the extras at their caps encodes, fits the
/// record cap and decodes to the same values (the size budget of spec
/// §3.10.3).
#[test]
fn a_record_with_every_field_and_the_extras_at_their_caps_fits_the_record_cap() {
    let share = MAX_EXTENSION_BYTES / MAX_EXTENSIONS;
    let top = u32::MAX - u32::try_from(MAX_EXTENSIONS + MAX_CAPABILITIES).expect("small");
    let extras = RecordExtras::new(
        (1..=MAX_CAPABILITIES)
            .map(|index| top + u32::try_from(index).expect("small"))
            .collect(),
        (1..=MAX_EXTENSIONS)
            .map(|index| {
                extension(
                    top + u32::try_from(index).expect("small"),
                    false,
                    &vec![0xee; share],
                )
            })
            .collect(),
    )
    .expect("every extra at its cap");

    let doc = signed(IdentityDoc {
        network_ids: (0..MAX_NETWORKS)
            .map(|index| {
                let mut id = vec![0xee; MAX_NETWORK_ID_BYTES];
                id[0] = u8::try_from(index).expect("fits");
                network(&id)
            })
            .collect(),
        ..identity_doc(extras.clone())
    });
    let bytes = doc.encode().expect("encodes");
    assert!(
        bytes.len() <= MAX_RECORD_BYTES,
        "IdentityDoc {}",
        bytes.len()
    );
    assert_eq!(Signed::<IdentityDoc>::decode(&bytes), Ok(doc));

    let list = signed(DeviceList {
        version: u64::MAX,
        devices: (0..MAX_DEVICE_ENTRIES)
            .map(|index| {
                let mut auth_public_key = [0x05; 33];
                auth_public_key[1..3]
                    .copy_from_slice(&u16::try_from(index).expect("fits").to_be_bytes());
                DeviceEntry {
                    auth_public_key,
                    device_id: 127,
                    state: DeviceState::Revoked,
                    added_at: 1,
                }
            })
            .collect(),
        ..device_list(extras.clone())
    });
    let bytes = list.encode().expect("encodes");
    assert!(
        bytes.len() <= MAX_RECORD_BYTES,
        "DeviceList {}",
        bytes.len()
    );
    assert_eq!(Signed::<DeviceList>::decode(&bytes), Ok(list));

    let profile = signed(Profile {
        version: u64::MAX,
        display_name: "n".repeat(MAX_DISPLAY_NAME_BYTES),
        bio: "\u{1F600}".repeat(MAX_BIO_CHARS),
        avatar_thumbnail: Some(Thumbnail {
            format: ImageFormat::Webp,
            width: AVATAR_THUMBNAIL_WIDTH,
            height: AVATAR_THUMBNAIL_HEIGHT,
            image: vec![0x52; MAX_AVATAR_THUMBNAIL_BYTES],
        }),
        banner_thumbnail: Some(Thumbnail {
            format: ImageFormat::Webp,
            width: BANNER_THUMBNAIL_WIDTH,
            height: BANNER_THUMBNAIL_HEIGHT,
            image: vec![0x52; MAX_BANNER_THUMBNAIL_BYTES],
        }),
        avatar_original: Some(ImageReference {
            format: ImageFormat::Webp,
            sha256: [0x3a; 32],
            byte_length: MAX_AVATAR_ORIGINAL_BYTES,
            width: MAX_AVATAR_ORIGINAL_WIDTH,
            height: MAX_AVATAR_ORIGINAL_HEIGHT,
        }),
        banner_original: Some(ImageReference {
            format: ImageFormat::Webp,
            sha256: [0x3b; 32],
            byte_length: MAX_BANNER_ORIGINAL_BYTES,
            width: MAX_BANNER_ORIGINAL_WIDTH,
            height: MAX_BANNER_ORIGINAL_HEIGHT,
        }),
        ..profile(extras)
    });
    let bytes = profile.encode().expect("encodes");
    assert!(bytes.len() <= MAX_RECORD_BYTES, "Profile {}", bytes.len());
    assert_eq!(Signed::<Profile>::decode(&bytes), Ok(profile));
}

// ------------------------------------------------------------ canonical form

/// The kind's record with one non-canonical spelling of a new field. Each
/// would decode to valid values; only the one-encoding rule refuses it.
fn non_canonical_spellings(kind: Kind) -> Vec<(&'static str, Vec<u8>)> {
    let extension_tag = kind.extensions_tag();
    let capability_tag = kind.capabilities_tag();
    let format_tag = kind.format_tag();
    let mut format_after_the_extensions = kind.wire(
        0,
        Vec::new(),
        vec![wire_extension(UNKNOWN_TYPE, false, b"a")],
    );
    format_after_the_extensions.extend_from_slice(&[format_tag, 0x02]);
    vec![
        (
            "critical written as false",
            appended(kind, true, &[extension_tag, 4, 0x08, 0x05, 0x10, 0x00]),
        ),
        (
            "critical as varint 2",
            appended(kind, true, &[extension_tag, 4, 0x08, 0x05, 0x10, 0x02]),
        ),
        (
            "critical as a padded varint",
            appended(
                kind,
                true,
                &[extension_tag, 5, 0x08, 0x05, 0x10, 0x81, 0x00],
            ),
        ),
        (
            "empty value written",
            appended(kind, true, &[extension_tag, 4, 0x08, 0x05, 0x1a, 0x00]),
        ),
        (
            "type written as zero",
            appended(kind, true, &[extension_tag, 2, 0x08, 0x00]),
        ),
        (
            "padded type",
            appended(kind, true, &[extension_tag, 3, 0x08, 0x85, 0x00]),
        ),
        (
            "value before type",
            appended(
                kind,
                true,
                &[extension_tag, 5, 0x1a, 0x01, b'a', 0x08, 0x05],
            ),
        ),
        (
            "type written twice",
            appended(kind, true, &[extension_tag, 4, 0x08, 0x06, 0x08, 0x05]),
        ),
        (
            "unknown field inside an extension",
            appended(kind, true, &[extension_tag, 4, 0x08, 0x05, 0x22, 0x00]),
        ),
        (
            "unpacked capability",
            appended(kind, true, &[kind.unpacked_capability_tag(), 0x05]),
        ),
        (
            "padded capability",
            appended(kind, true, &[capability_tag, 2, 0x81, 0x00]),
        ),
        (
            "capability over 32 bits",
            appended(
                kind,
                true,
                &[capability_tag, 5, 0x85, 0x80, 0x80, 0x80, 0x10],
            ),
        ),
        (
            "capabilities in two fields",
            appended(kind, true, &[capability_tag, 1, 1, capability_tag, 1, 2]),
        ),
        (
            "empty capabilities written",
            appended(kind, true, &[capability_tag, 0]),
        ),
        (
            "format written as zero",
            appended(kind, false, &[format_tag, 0x00]),
        ),
        (
            "padded format",
            appended(kind, false, &[format_tag, 0x82, 0x00]),
        ),
        (
            "format over 32 bits",
            appended(kind, false, &[format_tag, 0x82, 0x80, 0x80, 0x80, 0x10]),
        ),
        (
            "format written twice",
            appended(kind, true, &[format_tag, 0x02]),
        ),
        ("format after the extensions", format_after_the_extensions),
    ]
}

#[test]
fn a_non_canonical_spelling_of_the_new_fields_is_refused() {
    for kind in KINDS {
        for (spelling, bytes) in non_canonical_spellings(kind) {
            assert_eq!(
                kind.decode(&bytes).map(drop),
                Err(RecordEncodingError::NotCanonical),
                "{kind:?}: {spelling}"
            );
        }
    }
}

/// Control of the test above: the appending itself is canonical.
#[test]
fn a_hand_appended_canonical_field_decodes() {
    for kind in KINDS {
        let one_extension = appended(
            kind,
            true,
            &[kind.extensions_tag(), 5, 0x08, 0x05, 0x1a, 0x01, b'a'],
        );
        assert_eq!(
            kind.decode(&one_extension)
                .map(|extras| extras.extensions().to_vec()),
            Ok(vec![extension(UNKNOWN_TYPE, false, b"a")]),
            "{kind:?}"
        );
        let two_capabilities = appended(kind, true, &[kind.capabilities_tag(), 2, 0x01, 0x02]);
        assert_eq!(
            kind.decode(&two_capabilities)
                .map(|extras| extras.capabilities().to_vec()),
            Ok(vec![1, 2]),
            "{kind:?}"
        );
        let format_two = appended(kind, false, &[kind.format_tag(), 0x02]);
        assert_eq!(
            kind.decode(&format_two),
            Ok(RecordExtras::empty()),
            "{kind:?}"
        );
    }
}

// ------------------------------------------------------------ logs

#[test]
fn the_debug_form_of_the_extras_shows_no_value_byte() {
    let extras =
        RecordExtras::new(vec![7], vec![extension(UNKNOWN_TYPE, false, b"MARKER")]).expect("valid");
    for shown in [
        format!("{extras:?}"),
        format!("{:?}", extras.extensions()[0]),
    ] {
        assert!(
            !shown.contains("MARKER") && !shown.contains("77, 65, 82"),
            "value bytes in {shown}"
        );
    }
}

#[test]
fn the_new_fields_are_named_in_refusals() {
    assert_eq!(RecordField::Capabilities.to_string(), "capabilities");
    assert_eq!(RecordField::Extensions.to_string(), "extensions");
}
