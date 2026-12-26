// SPDX-License-Identifier: AGPL-3.0-only
//! Structural rules, canonical form and layouts of the identity records. The
//! records here carry arbitrary bytes in the key and signature fields: this
//! crate checks lengths and structure only, and the real keys and signatures
//! are tested in `pigeon-crypto`.

use prost::Message as _;

use super::layout::{IMAGE_NONE, STATE_LISTED, STATE_REVOKED};
use super::*;

mod bio;

fn signature() -> RecordSignature {
    RecordSignature::new([0xc1; 64], Box::new([0xd2; 4627]))
}

fn network(bytes: &[u8]) -> NetworkId {
    NetworkId::new(bytes.to_vec()).expect("valid network id")
}

fn identity_doc() -> IdentityDoc {
    IdentityDoc {
        account_id: [0xa1; 32],
        version: 7,
        identity_public_key: [0x05; 33],
        identity_pq_public_key: Box::new([0xb2; 2592]),
        network_ids: vec![network(b"family"), network(b"public")],
        extras: RecordExtras::empty(),
    }
}

fn device_entry(key_byte: u8, device_id: u8, state: DeviceState) -> DeviceEntry {
    let mut auth_public_key = [0x05; 33];
    auth_public_key[1] = key_byte;
    DeviceEntry {
        auth_public_key,
        device_id,
        state,
        added_at: 1,
    }
}

fn device_list() -> DeviceList {
    DeviceList {
        account_id: [0xa1; 32],
        version: 3,
        floor: 0,
        compacted_count: 0,
        devices: vec![
            device_entry(0x10, 1, DeviceState::Listed),
            device_entry(0x20, 1, DeviceState::Revoked),
        ],
        extras: RecordExtras::empty(),
    }
}

fn avatar_thumbnail(image: &[u8]) -> Thumbnail {
    Thumbnail {
        format: ImageFormat::Webp,
        width: AVATAR_THUMBNAIL_WIDTH,
        height: AVATAR_THUMBNAIL_HEIGHT,
        image: image.to_vec(),
    }
}

fn banner_thumbnail(image: &[u8]) -> Thumbnail {
    Thumbnail {
        format: ImageFormat::Webp,
        width: BANNER_THUMBNAIL_WIDTH,
        height: BANNER_THUMBNAIL_HEIGHT,
        image: image.to_vec(),
    }
}

fn reference(byte: u8, byte_length: u32, size: (u16, u16)) -> ImageReference {
    ImageReference {
        format: ImageFormat::Webp,
        sha256: [byte; 32],
        byte_length,
        width: size.0,
        height: size.1,
    }
}

fn profile() -> Profile {
    Profile {
        account_id: [0xa1; 32],
        version: 2,
        display_name: "Alice Ω".to_owned(),
        bio: "Hi\nΩ".to_owned(),
        avatar_thumbnail: Some(avatar_thumbnail(b"RIFF")),
        banner_thumbnail: Some(banner_thumbnail(b"RIF")),
        avatar_original: Some(reference(0x3a, 40_000, (800, 800))),
        banner_original: Some(reference(0x3b, 900_000, (1800, 600))),
        extras: RecordExtras::empty(),
    }
}

fn empty_profile() -> Profile {
    Profile {
        display_name: String::new(),
        bio: String::new(),
        avatar_thumbnail: None,
        banner_thumbnail: None,
        avatar_original: None,
        banner_original: None,
        ..profile()
    }
}

fn signed<F>(fields: F) -> Signed<F> {
    Signed {
        fields,
        signature: signature(),
    }
}

/// The protobuf encoding of one wire message, for building non-canonical inputs.
fn encoded<M: prost::Message>(message: &M) -> Vec<u8> {
    message.encode_to_vec()
}

// ------------------------------------------------------------ round trips

#[test]
fn every_record_decodes_to_the_values_it_was_encoded_from() {
    let doc = signed(identity_doc());
    let bytes = doc.encode().expect("encode");
    assert_eq!(Signed::<IdentityDoc>::decode(&bytes), Ok(doc));

    let list = signed(device_list());
    let bytes = list.encode().expect("encode");
    assert_eq!(Signed::<DeviceList>::decode(&bytes), Ok(list));

    let profile = signed(profile());
    let bytes = profile.encode().expect("encode");
    assert_eq!(Signed::<Profile>::decode(&bytes), Ok(profile));
}

#[test]
fn a_profile_without_images_and_with_an_empty_name_round_trips() {
    let record = signed(empty_profile());
    let bytes = record.encode().expect("encode");
    assert_eq!(Signed::<Profile>::decode(&bytes), Ok(record));
}

// ------------------------------------------------------------ size first

#[test]
fn a_record_over_the_cap_is_refused_before_protobuf_runs() {
    // Not protobuf at all: if the decoder ran first this would be `Malformed`.
    let garbage = vec![0xff; MAX_RECORD_BYTES + 1];
    let expected = RecordEncodingError::TooLarge {
        len: MAX_RECORD_BYTES + 1,
        max: MAX_RECORD_BYTES,
    };
    assert_eq!(Signed::<IdentityDoc>::decode(&garbage), Err(expected));
    assert_eq!(Signed::<DeviceList>::decode(&garbage), Err(expected));
    assert_eq!(Signed::<Profile>::decode(&garbage), Err(expected));
}

/// Lengths from one over the record cap up to the 65 536-byte message cap are
/// refused at decode (they would answer `INTERNAL` at fetch), and the cap
/// itself is not.
#[test]
fn a_record_from_one_over_the_cap_to_the_message_cap_is_refused_at_decode() {
    assert_eq!(MAX_RECORD_BYTES, 65_520);
    for len in [MAX_RECORD_BYTES + 1, MAX_RECORD_BYTES + 16, 64 * 1024] {
        let garbage = vec![0xff; len];
        let expected = RecordEncodingError::TooLarge {
            len,
            max: MAX_RECORD_BYTES,
        };
        assert_eq!(Signed::<IdentityDoc>::decode(&garbage), Err(expected));
        assert_eq!(Signed::<DeviceList>::decode(&garbage), Err(expected));
        assert_eq!(Signed::<Profile>::decode(&garbage), Err(expected));
    }
    let at_cap = vec![0xff; MAX_RECORD_BYTES];
    assert_ne!(
        Signed::<IdentityDoc>::decode(&at_cap).err(),
        Some(RecordEncodingError::TooLarge {
            len: MAX_RECORD_BYTES,
            max: MAX_RECORD_BYTES
        })
    );
}

#[test]
fn a_record_at_every_cap_still_fits_the_record_limit() {
    let doc = signed(IdentityDoc {
        network_ids: (0..MAX_NETWORKS)
            .map(|index| {
                let mut id = vec![0xee; MAX_NETWORK_ID_BYTES];
                id[0] = u8::try_from(index).expect("fits");
                network(&id)
            })
            .collect(),
        ..identity_doc()
    });
    let doc_bytes = doc.encode().expect("encode");
    assert_eq!(Signed::<IdentityDoc>::decode(&doc_bytes), Ok(doc));

    let list = signed(DeviceList {
        version: u64::MAX,
        devices: (0..MAX_DEVICE_ENTRIES)
            .map(|index| {
                let mut auth_public_key = [0x05; 33];
                auth_public_key[1..3]
                    .copy_from_slice(&u16::try_from(index).expect("fits").to_be_bytes());
                DeviceEntry {
                    auth_public_key,
                    device_id: MAX_DEVICE_ID,
                    state: DeviceState::Listed,
                    added_at: 1,
                }
            })
            .collect(),
        ..device_list()
    });
    let list_bytes = list.encode().expect("encode");
    assert!(list_bytes.len() <= MAX_RECORD_BYTES);
    assert_eq!(Signed::<DeviceList>::decode(&list_bytes), Ok(list));

    let profile = signed(Profile {
        display_name: "n".repeat(MAX_DISPLAY_NAME_BYTES),
        bio: "\u{1F600}".repeat(MAX_BIO_CHARS),
        avatar_thumbnail: Some(avatar_thumbnail(&vec![0x77; MAX_AVATAR_THUMBNAIL_BYTES])),
        banner_thumbnail: Some(banner_thumbnail(&vec![0x78; MAX_BANNER_THUMBNAIL_BYTES])),
        avatar_original: Some(reference(
            0xff,
            MAX_AVATAR_ORIGINAL_BYTES,
            (MAX_AVATAR_ORIGINAL_WIDTH, MAX_AVATAR_ORIGINAL_HEIGHT),
        )),
        banner_original: Some(reference(
            0xff,
            MAX_BANNER_ORIGINAL_BYTES,
            (MAX_BANNER_ORIGINAL_WIDTH, MAX_BANNER_ORIGINAL_HEIGHT),
        )),
        ..profile()
    });
    let profile_bytes = profile.encode().expect("encode");
    assert!(profile_bytes.len() <= MAX_RECORD_BYTES);
    assert_eq!(Signed::<Profile>::decode(&profile_bytes), Ok(profile));
}

// ------------------------------------------------------------ canonical form

#[test]
fn an_unknown_field_is_refused_as_not_canonical() {
    let mut bytes = signed(identity_doc()).encode().expect("encode");
    bytes.extend_from_slice(&[0x50, 0x01]); // field 10, varint 1: prost skips it
    assert_eq!(
        Signed::<IdentityDoc>::decode(&bytes),
        Err(RecordEncodingError::NotCanonical)
    );
}

#[test]
fn fields_out_of_order_are_refused_as_not_canonical() {
    let wire_record = wire::DeviceList {
        account_id: vec![0xa1; 32],
        version: 3,
        devices: Vec::new(),
        classical_signature: vec![0xc1; 64],
        post_quantum_signature: vec![0xd2; 4627],
        format: RECORD_FORMAT,
        capabilities: Vec::new(),
        extensions: Vec::new(),
        floor: 0,
        compacted_count: 0,
    };
    let canonical = encoded(&wire_record);
    assert!(Signed::<DeviceList>::decode(&canonical).is_ok());
    // The version field moved after the signatures: same values, other bytes.
    let version_only = encoded(&wire::DeviceList {
        version: 3,
        ..Default::default()
    });
    let without_version = encoded(&wire::DeviceList {
        version: 0,
        ..wire_record
    });
    let reordered = [without_version, version_only].concat();
    assert_eq!(
        Signed::<DeviceList>::decode(&reordered),
        Err(RecordEncodingError::NotCanonical)
    );
}

#[test]
fn an_explicit_default_and_a_padded_varint_are_refused_as_not_canonical() {
    let canonical = signed(empty_profile()).encode().expect("encode");
    // Field 2 (version) is the second field: tag 0x10, value 2.
    let version_at = 2 + 32; // tag and length of account_id, then its bytes
    assert_eq!(&canonical[version_at..version_at + 2], &[0x10, 0x02]);

    let mut padded = canonical.clone();
    padded.splice(version_at..version_at + 2, [0x10, 0x82, 0x00]);
    assert_eq!(
        Signed::<Profile>::decode(&padded),
        Err(RecordEncodingError::NotCanonical)
    );

    // The empty display name written out (field 3, length 0) right after the
    // version: protobuf reads the same values, the encoding is not canonical.
    let mut explicit_default = canonical;
    explicit_default.splice(version_at + 2..version_at + 2, [0x1a, 0x00]);
    assert!(wire::Profile::decode(explicit_default.as_slice()).is_ok());
    assert_eq!(
        Signed::<Profile>::decode(&explicit_default),
        Err(RecordEncodingError::NotCanonical)
    );
}

#[test]
fn a_repeated_singular_field_is_refused_as_not_canonical() {
    let mut bytes = signed(identity_doc()).encode().expect("encode");
    bytes.extend_from_slice(&[0x10, 0x07]); // version again: protobuf keeps the last
    assert_eq!(
        Signed::<IdentityDoc>::decode(&bytes),
        Err(RecordEncodingError::NotCanonical)
    );
}

#[test]
fn bytes_that_are_not_protobuf_are_malformed() {
    assert_eq!(
        Signed::<IdentityDoc>::decode(&[0x0a, 0xff]),
        Err(RecordEncodingError::Malformed)
    );
}

// ------------------------------------------------------------ exact lengths

#[test]
fn every_fixed_length_field_is_checked_exactly() {
    let full = signed(identity_doc()).encode().expect("encode");
    let base = wire::IdentityDoc::decode(full.as_slice()).expect("decodes");
    let cases: [(wire::IdentityDoc, RecordField, usize); 5] = [
        (
            wire::IdentityDoc {
                account_id: vec![0xa1; 31],
                ..base.clone()
            },
            RecordField::AccountId,
            31,
        ),
        (
            wire::IdentityDoc {
                identity_public_key: vec![0x05; 34],
                ..base.clone()
            },
            RecordField::IdentityPublicKey,
            34,
        ),
        (
            wire::IdentityDoc {
                identity_pq_public_key: vec![0xb2; 2591],
                ..base.clone()
            },
            RecordField::IdentityPqPublicKey,
            2591,
        ),
        (
            wire::IdentityDoc {
                classical_signature: Vec::new(),
                ..base.clone()
            },
            RecordField::ClassicalSignature,
            0,
        ),
        (
            wire::IdentityDoc {
                post_quantum_signature: vec![0xd2; 4628],
                ..base
            },
            RecordField::PostQuantumSignature,
            4628,
        ),
    ];
    for (message, field, len) in cases {
        assert_eq!(
            Signed::<IdentityDoc>::decode(&encoded(&message)),
            Err(RecordEncodingError::FieldLength { field, len }),
            "{field}"
        );
    }
}

#[test]
fn a_record_with_only_one_signature_is_refused() {
    for (classical, post_quantum) in [(vec![0xc1; 64], Vec::new()), (Vec::new(), vec![0xd2; 4627])]
    {
        let message = wire::Profile {
            account_id: vec![0xa1; 32],
            version: 1,
            classical_signature: classical,
            post_quantum_signature: post_quantum,
            format: RECORD_FORMAT,
            ..Default::default()
        };
        assert!(matches!(
            Signed::<Profile>::decode(&encoded(&message)),
            Err(RecordEncodingError::FieldLength { .. })
        ));
    }
}

#[test]
fn the_signature_fields_swapped_are_refused_by_their_lengths() {
    let message = wire::Profile {
        account_id: vec![0xa1; 32],
        version: 1,
        classical_signature: vec![0xd2; 4627],
        post_quantum_signature: vec![0xc1; 64],
        format: RECORD_FORMAT,
        ..Default::default()
    };
    assert_eq!(
        Signed::<Profile>::decode(&encoded(&message)),
        Err(RecordEncodingError::FieldLength {
            field: RecordField::ClassicalSignature,
            len: 4627
        })
    );
}

// ------------------------------------------------------------ ML-DSA-87 lengths

/// FIPS 204 table 2: an ML-DSA-87 public key is 2 592 bytes (the PQ identity
/// key of spec §3.13.7). The literal is the standard's, not the constant's.
#[test]
fn the_identity_pq_key_length_is_the_ml_dsa_87_length() {
    assert_eq!(IDENTITY_PQ_PUBLIC_KEY_BYTES, 2592);
}

/// FIPS 204 table 2: an ML-DSA-87 signature is 4 627 bytes.
#[test]
fn the_post_quantum_signature_length_is_the_ml_dsa_87_length() {
    assert_eq!(POST_QUANTUM_SIGNATURE_BYTES, 4627);
}

// ------------------------------------------------------------ IdentityDoc

#[test]
fn network_ids_must_be_strictly_ascending() {
    for network_ids in [
        vec![network(b"public"), network(b"family")],
        vec![network(b"family"), network(b"family")],
    ] {
        let record = signed(IdentityDoc {
            network_ids,
            ..identity_doc()
        });
        let expected = RecordEncodingError::NotInCanonicalOrder {
            field: RecordField::NetworkIds,
        };
        assert_eq!(record.encode(), Err(expected));
        assert_eq!(record.fields.signed_message(), Err(expected));
        let message = identity_doc_wire_with_networks(&record.fields.network_ids);
        assert_eq!(
            Signed::<IdentityDoc>::decode(&encoded(&message)),
            Err(expected)
        );
    }
}

fn identity_doc_wire_with_networks(network_ids: &[NetworkId]) -> wire::IdentityDoc {
    let full = signed(identity_doc()).encode().expect("encode");
    wire::IdentityDoc {
        network_ids: network_ids
            .iter()
            .map(|id| id.as_bytes().to_vec())
            .collect(),
        ..wire::IdentityDoc::decode(full.as_slice()).expect("decodes")
    }
}

#[test]
fn a_network_id_is_one_to_255_bytes() {
    assert!(NetworkId::new(vec![0; 1]).is_ok());
    assert!(NetworkId::new(vec![0; 255]).is_ok());
    for len in [0, 256] {
        assert_eq!(
            NetworkId::new(vec![0; len]),
            Err(RecordEncodingError::FieldLength {
                field: RecordField::NetworkId,
                len
            })
        );
    }
    let message = wire::IdentityDoc {
        network_ids: vec![Vec::new()],
        ..identity_doc_wire_with_networks(&[])
    };
    assert_eq!(
        Signed::<IdentityDoc>::decode(&encoded(&message)),
        Err(RecordEncodingError::FieldLength {
            field: RecordField::NetworkId,
            len: 0
        })
    );
}

#[test]
fn more_than_the_cap_of_networks_is_refused() {
    let network_ids: Vec<NetworkId> = (0..=MAX_NETWORKS)
        .map(|index| network(&[u8::try_from(index).expect("fits")]))
        .collect();
    let record = IdentityDoc {
        network_ids,
        ..identity_doc()
    };
    let expected = RecordEncodingError::TooManyEntries {
        field: RecordField::NetworkIds,
        count: MAX_NETWORKS + 1,
        max: MAX_NETWORKS,
    };
    assert_eq!(record.validate(), Err(expected));
    let message = identity_doc_wire_with_networks(&record.network_ids);
    assert_eq!(
        Signed::<IdentityDoc>::decode(&encoded(&message)),
        Err(expected)
    );
}

// ------------------------------------------------------------ DeviceList

fn device_list_wire(devices: Vec<wire::DeviceEntry>) -> wire::DeviceList {
    wire::DeviceList {
        account_id: vec![0xa1; 32],
        version: 3,
        devices,
        classical_signature: vec![0xc1; 64],
        post_quantum_signature: vec![0xd2; 4627],
        format: RECORD_FORMAT,
        capabilities: Vec::new(),
        extensions: Vec::new(),
        floor: 0,
        compacted_count: 0,
    }
}

fn entry_wire(key_byte: u8, device_id: u32) -> wire::DeviceEntry {
    let mut auth_public_key = vec![0x05; 33];
    auth_public_key[1] = key_byte;
    wire::DeviceEntry {
        auth_public_key,
        device_id,
        revoked: false,
        added_at: 1,
    }
}

#[test]
fn device_ids_outside_1_to_127_are_refused() {
    for device_id in [0, 128, 256, u32::MAX] {
        let message = device_list_wire(vec![entry_wire(1, device_id)]);
        assert_eq!(
            Signed::<DeviceList>::decode(&encoded(&message)),
            Err(RecordEncodingError::InvalidDeviceId(device_id))
        );
    }
    let record = DeviceList {
        devices: vec![device_entry(1, 128, DeviceState::Revoked)],
        ..device_list()
    };
    assert_eq!(
        record.signed_message(),
        Err(RecordEncodingError::InvalidDeviceId(128))
    );
}

#[test]
fn devices_must_be_strictly_ascending_by_key() {
    let expected = Err(RecordEncodingError::NotInCanonicalOrder {
        field: RecordField::Devices,
    });
    // Descending keys, and one key twice (even under two ids).
    for entries in [
        vec![entry_wire(2, 1), entry_wire(1, 2)],
        vec![entry_wire(1, 1), entry_wire(1, 2)],
    ] {
        let message = device_list_wire(entries);
        assert_eq!(Signed::<DeviceList>::decode(&encoded(&message)), expected);
    }
    // Two keys under one id are allowed: the record keeps both, the reader
    // decides which holds the id (pigeon-crypto).
    let two_under_one_id = device_list_wire(vec![entry_wire(1, 5), entry_wire(2, 5)]);
    assert!(Signed::<DeviceList>::decode(&encoded(&two_under_one_id)).is_ok());
}

#[test]
fn a_device_key_of_the_wrong_length_is_refused() {
    for len in [0, 32, 34] {
        let entry = wire::DeviceEntry {
            auth_public_key: vec![0x05; len],
            ..entry_wire(1, 4)
        };
        assert_eq!(
            Signed::<DeviceList>::decode(&encoded(&device_list_wire(vec![entry]))),
            Err(RecordEncodingError::FieldLength {
                field: RecordField::DeviceAuthPublicKey,
                len
            })
        );
    }
}

#[test]
fn more_than_the_cap_of_device_entries_is_refused() {
    let record = DeviceList {
        devices: (0..=MAX_DEVICE_ENTRIES)
            .map(|index| {
                let mut auth_public_key = [0x05; 33];
                auth_public_key[1..3]
                    .copy_from_slice(&u16::try_from(index).expect("fits").to_be_bytes());
                DeviceEntry {
                    auth_public_key,
                    device_id: 1,
                    state: DeviceState::Revoked,
                    added_at: 1,
                }
            })
            .collect(),
        ..device_list()
    };
    assert_eq!(
        record.validate(),
        Err(RecordEncodingError::TooManyEntries {
            field: RecordField::Devices,
            count: MAX_DEVICE_ENTRIES + 1,
            max: MAX_DEVICE_ENTRIES
        })
    );
}

// ------------------------------------------------------------ Profile

fn profile_wire() -> wire::Profile {
    wire::Profile {
        account_id: vec![0xa1; 32],
        version: 1,
        classical_signature: vec![0xc1; 64],
        post_quantum_signature: vec![0xd2; 4627],
        format: RECORD_FORMAT,
        ..Default::default()
    }
}

fn webp_wire(width: u32, height: u32, image: Vec<u8>) -> wire::Thumbnail {
    wire::Thumbnail {
        format: i32::from(wire::ImageFormat::Webp),
        width,
        height,
        image,
    }
}

/// The four image slots of a `Profile`: both thumbnails and both originals.
const IMAGE_SLOTS: [RecordField; 4] = [
    RecordField::AvatarThumbnail,
    RecordField::BannerThumbnail,
    RecordField::AvatarOriginal,
    RecordField::BannerOriginal,
];

/// A wire `Profile` whose one image, in `slot`, declares `format`; every other
/// field of that image is valid.
fn profile_wire_with_image(slot: RecordField, format: i32) -> wire::Profile {
    let thumbnail = |width, height| {
        Some(wire::Thumbnail {
            format,
            ..webp_wire(width, height, vec![1])
        })
    };
    let reference = Some(wire::ImageReference {
        format,
        sha256: vec![0; 32],
        byte_length: 1,
        width: 1,
        height: 1,
    });
    match slot {
        RecordField::AvatarThumbnail => wire::Profile {
            avatar_thumbnail: thumbnail(192, 192),
            ..profile_wire()
        },
        RecordField::BannerThumbnail => wire::Profile {
            banner_thumbnail: thumbnail(768, 256),
            ..profile_wire()
        },
        RecordField::AvatarOriginal => wire::Profile {
            avatar_original: reference,
            ..profile_wire()
        },
        RecordField::BannerOriginal => wire::Profile {
            banner_original: reference,
            ..profile_wire()
        },
        other => panic!("{other:?} is not an image slot"),
    }
}

/// The one format rule of every image slot, both originals included: a format
/// other than WebP is refused with the slot named. PNG (1) and JPEG (2) are
/// reserved, so a received `Profile` never names a PNG or JPEG decoder
/// (ADR 0017 IC1); `UNSPECIFIED` (0) and unknown values are outside the list.
#[test]
fn an_image_format_other_than_webp_is_refused_in_every_image_slot() {
    for field in IMAGE_SLOTS {
        for format in [0, 1, 2, 4, -1] {
            assert_eq!(
                Signed::<Profile>::decode(&encoded(&profile_wire_with_image(field, format))),
                Err(RecordEncodingError::InvalidImageFormat { field, format }),
                "{field:?} with format {format}"
            );
        }
    }
}

#[test]
fn webp_is_accepted_in_every_image_slot() {
    let webp = i32::from(wire::ImageFormat::Webp);
    for field in IMAGE_SLOTS {
        let fields = Signed::<Profile>::decode(&encoded(&profile_wire_with_image(field, webp)))
            .unwrap_or_else(|error| panic!("{field:?}: {error}"))
            .fields;
        let thumbnails = [&fields.avatar_thumbnail, &fields.banner_thumbnail];
        let originals = [&fields.avatar_original, &fields.banner_original];
        let formats: Vec<ImageFormat> = thumbnails
            .into_iter()
            .flatten()
            .map(|thumbnail| thumbnail.format)
            .chain(
                originals
                    .into_iter()
                    .flatten()
                    .map(|reference| reference.format),
            )
            .collect();
        assert_eq!(formats, [ImageFormat::Webp], "{field:?}");
    }
}

/// A thumbnail declares exactly its slot's size (192x192, 768x256).
#[test]
fn a_thumbnail_of_another_declared_size_is_refused() {
    for (width, height) in [(191, 192), (192, 193), (600, 200), (0, 0)] {
        let message = wire::Profile {
            avatar_thumbnail: Some(webp_wire(width, height, vec![1])),
            ..profile_wire()
        };
        assert_eq!(
            Signed::<Profile>::decode(&encoded(&message)),
            Err(RecordEncodingError::InvalidDimensions {
                field: RecordField::AvatarThumbnail,
                width,
                height
            })
        );
    }
    let swapped = Profile {
        banner_thumbnail: Some(Thumbnail {
            width: BANNER_THUMBNAIL_HEIGHT,
            height: BANNER_THUMBNAIL_WIDTH,
            ..banner_thumbnail(b"x")
        }),
        ..profile()
    };
    assert!(matches!(
        swapped.validate(),
        Err(RecordEncodingError::InvalidDimensions {
            field: RecordField::BannerThumbnail,
            ..
        })
    ));
}

#[test]
fn a_declared_size_over_16_bits_is_refused_on_decode() {
    let message = wire::Profile {
        banner_thumbnail: Some(webp_wire(768 + 65_536, 256, vec![1])),
        ..profile_wire()
    };
    assert_eq!(
        Signed::<Profile>::decode(&encoded(&message)),
        Err(RecordEncodingError::InvalidDimensions {
            field: RecordField::BannerThumbnail,
            width: 768 + 65_536,
            height: 256
        })
    );
}

#[test]
fn an_empty_thumbnail_is_refused() {
    let message = wire::Profile {
        avatar_thumbnail: Some(webp_wire(192, 192, Vec::new())),
        ..profile_wire()
    };
    assert_eq!(
        Signed::<Profile>::decode(&encoded(&message)),
        Err(RecordEncodingError::FieldLength {
            field: RecordField::AvatarThumbnail,
            len: 0
        })
    );
}

#[test]
fn a_reference_needs_a_32_byte_hash_and_at_least_one_byte() {
    let short_hash = wire::Profile {
        banner_original: Some(wire::ImageReference {
            format: i32::from(wire::ImageFormat::Webp),
            sha256: vec![0; 31],
            byte_length: 10,
            width: 10,
            height: 10,
        }),
        ..profile_wire()
    };
    assert_eq!(
        Signed::<Profile>::decode(&encoded(&short_hash)),
        Err(RecordEncodingError::FieldLength {
            field: RecordField::ImageSha256,
            len: 31
        })
    );
    let zero_length = Profile {
        banner_original: Some(reference(1, 0, (10, 10))),
        ..profile()
    };
    assert_eq!(
        zero_length.validate(),
        Err(RecordEncodingError::FieldLength {
            field: RecordField::BannerOriginal,
            len: 0
        })
    );
}

/// Caps per slot: avatar original at most 1 MiB and 1024x1024, banner
/// original at most 2 MiB and 1800x600 (provisional); at least 1x1.
#[test]
fn an_original_descriptor_outside_its_slots_caps_is_refused() {
    let over_bytes = Profile {
        avatar_original: Some(reference(1, MAX_AVATAR_ORIGINAL_BYTES + 1, (10, 10))),
        ..profile()
    };
    assert!(matches!(
        over_bytes.validate(),
        Err(RecordEncodingError::FieldLength {
            field: RecordField::AvatarOriginal,
            ..
        })
    ));
    // The banner's byte cap is larger than the avatar's: the slot decides.
    let banner_at_avatar_cap_plus_one = Profile {
        banner_original: Some(reference(1, MAX_AVATAR_ORIGINAL_BYTES + 1, (10, 10))),
        ..profile()
    };
    assert_eq!(banner_at_avatar_cap_plus_one.validate(), Ok(()));
    for (width, height) in [
        (MAX_BANNER_ORIGINAL_WIDTH + 1, 600),
        (1800, MAX_BANNER_ORIGINAL_HEIGHT + 1),
        (0, 600),
        (1800, 0),
    ] {
        let record = Profile {
            banner_original: Some(reference(1, 10, (width, height))),
            ..profile()
        };
        assert_eq!(
            record.validate(),
            Err(RecordEncodingError::InvalidDimensions {
                field: RecordField::BannerOriginal,
                width: u32::from(width),
                height: u32::from(height)
            })
        );
    }
}

#[test]
fn a_display_name_or_thumbnail_over_its_cap_is_refused() {
    let long_name = Profile {
        display_name: "n".repeat(MAX_DISPLAY_NAME_BYTES + 1),
        ..profile()
    };
    assert_eq!(
        long_name.signed_message(),
        Err(RecordEncodingError::FieldLength {
            field: RecordField::DisplayName,
            len: MAX_DISPLAY_NAME_BYTES + 1
        })
    );
    let avatar_message = wire::Profile {
        avatar_thumbnail: Some(webp_wire(192, 192, vec![0; MAX_AVATAR_THUMBNAIL_BYTES + 1])),
        ..profile_wire()
    };
    let banner_message = wire::Profile {
        banner_thumbnail: Some(webp_wire(768, 256, vec![0; MAX_BANNER_THUMBNAIL_BYTES + 1])),
        ..profile_wire()
    };
    for (message, field, len) in [
        (
            avatar_message,
            RecordField::AvatarThumbnail,
            MAX_AVATAR_THUMBNAIL_BYTES + 1,
        ),
        (
            banner_message,
            RecordField::BannerThumbnail,
            MAX_BANNER_THUMBNAIL_BYTES + 1,
        ),
    ] {
        assert_eq!(
            Signed::<Profile>::decode(&encoded(&message)),
            Err(RecordEncodingError::FieldLength { field, len })
        );
    }
}

#[test]
fn a_display_name_that_is_not_utf8_is_malformed() {
    let mut bytes = encoded(&wire::Profile {
        account_id: vec![0xa1; 32],
        version: 1,
        display_name: "ab".to_owned(),
        ..Default::default()
    });
    let name_at = bytes.len() - 2;
    bytes[name_at] = 0xff;
    assert_eq!(
        Signed::<Profile>::decode(&bytes),
        Err(RecordEncodingError::Malformed)
    );
}

// ------------------------------------------------------------ signed bytes

/// The extras tail of no capability and no extension: two zero counts.
const NO_EXTRAS: &[u8] = &[0x00, 0x00];

/// The layouts of ADR 0011 §2.2, written out byte by byte here independently
/// of `layout.rs`.
#[test]
fn the_signed_messages_follow_the_documented_layouts() {
    let mut expected = b"pigeon.identity-doc.v2".to_vec();
    expected.extend_from_slice(&[0xa1; 32]);
    expected.extend_from_slice(&7_u64.to_be_bytes());
    expected.extend_from_slice(&[0x05; 33]);
    expected.extend_from_slice(&[0xb2; 2592]);
    expected.extend_from_slice(&[2, 6]);
    expected.extend_from_slice(b"family");
    expected.push(6);
    expected.extend_from_slice(b"public");
    expected.extend_from_slice(NO_EXTRAS);
    assert_eq!(identity_doc().signed_message(), Ok(expected));

    let mut expected = b"pigeon.device-list.v2".to_vec();
    expected.extend_from_slice(&[0xa1; 32]);
    expected.extend_from_slice(&3_u64.to_be_bytes());
    // No checkpoint: floor 0 and compacted count 0.
    expected.extend_from_slice(&0_u64.to_be_bytes());
    expected.extend_from_slice(&0_u32.to_be_bytes());
    expected.extend_from_slice(&[0x00, 0x02]);
    for (key_byte, state) in [(0x10, STATE_LISTED), (0x20, STATE_REVOKED)] {
        let mut key = [0x05; 33];
        key[1] = key_byte;
        expected.extend_from_slice(&key);
        expected.extend_from_slice(&[1, state]);
        expected.extend_from_slice(&1_u64.to_be_bytes());
    }
    expected.extend_from_slice(NO_EXTRAS);
    assert_eq!(device_list().signed_message(), Ok(expected));
    assert_eq!(
        (STATE_LISTED, STATE_REVOKED, IMAGE_NONE),
        (0x01, 0x02, 0x00)
    );

    let mut expected = b"pigeon.profile.v2".to_vec();
    expected.extend_from_slice(&[0xa1; 32]);
    expected.extend_from_slice(&2_u64.to_be_bytes());
    expected.extend_from_slice(&[0x00, 0x08]);
    expected.extend_from_slice("Alice Ω".as_bytes());
    expected.extend_from_slice(&[0x00, 0x05]);
    expected.extend_from_slice("Hi\nΩ".as_bytes());
    expected.extend_from_slice(&[0x03, 0, 192, 0, 192, 0, 0, 0, 4]);
    expected.extend_from_slice(b"RIFF");
    expected.extend_from_slice(&[0x03, 0x03, 0x00, 0x01, 0x00, 0, 0, 0, 3]);
    expected.extend_from_slice(b"RIF");
    expected.push(0x03);
    expected.extend_from_slice(&[0x3a; 32]);
    expected.extend_from_slice(&40_000_u32.to_be_bytes());
    expected.extend_from_slice(&[0x03, 0x20, 0x03, 0x20]);
    expected.push(0x03);
    expected.extend_from_slice(&[0x3b; 32]);
    expected.extend_from_slice(&900_000_u32.to_be_bytes());
    expected.extend_from_slice(&[0x07, 0x08, 0x02, 0x58]);
    expected.extend_from_slice(NO_EXTRAS);
    assert_eq!(profile().signed_message(), Ok(expected));

    let mut expected = b"pigeon.profile.v2".to_vec();
    expected.extend_from_slice(&[0xa1; 32]);
    expected.extend_from_slice(&2_u64.to_be_bytes());
    expected.extend_from_slice(&[0, 0, 0, 0, 0x00, 0x00, 0x00, 0x00]);
    expected.extend_from_slice(NO_EXTRAS);
    assert_eq!(empty_profile().signed_message(), Ok(expected));
}

#[test]
fn every_signed_message_starts_with_its_records_domain() {
    assert!(
        identity_doc()
            .signed_message()
            .expect("valid")
            .starts_with(IDENTITY_DOC_DOMAIN.as_bytes())
    );
    assert!(
        device_list()
            .signed_message()
            .expect("valid")
            .starts_with(DEVICE_LIST_DOMAIN.as_bytes())
    );
    assert!(
        profile()
            .signed_message()
            .expect("valid")
            .starts_with(PROFILE_DOMAIN.as_bytes())
    );
    assert_eq!(
        IdentityDoc::DOMAIN.as_bytes(),
        IDENTITY_DOC_DOMAIN.as_bytes()
    );
    assert_eq!(DeviceList::DOMAIN.as_bytes(), DEVICE_LIST_DOMAIN.as_bytes());
    assert_eq!(Profile::DOMAIN.as_bytes(), PROFILE_DOMAIN.as_bytes());
}

/// Each binding field changes the signed bytes, so a signature cannot move to
/// another account or version (ADR 0011 §2.1).
#[test]
fn account_and_version_are_inside_every_signed_message() {
    let doc = identity_doc();
    let other_account = IdentityDoc {
        account_id: [0xa2; 32],
        ..doc.clone()
    };
    let other_version = IdentityDoc {
        version: 8,
        ..doc.clone()
    };
    assert_ne!(doc.signed_message(), other_account.signed_message());
    assert_ne!(doc.signed_message(), other_version.signed_message());

    let list = device_list();
    assert_ne!(
        list.signed_message(),
        DeviceList {
            version: 4,
            ..list.clone()
        }
        .signed_message()
    );
    let profile = profile();
    assert_ne!(
        profile.signed_message(),
        Profile {
            account_id: [0; 32],
            ..profile.clone()
        }
        .signed_message()
    );
}

// ------------------------------------------------------------ Debug

#[test]
fn debug_forms_carry_no_key_signature_name_bio_or_image_bytes() {
    let printed = format!(
        "{:?} {:?} {:?}",
        signed(identity_doc()),
        signed(device_list()).signature,
        signed(Profile {
            bio: "SENTINEL-BIO".to_owned(),
            ..profile()
        })
    );
    assert!(printed.contains("bio_len: 12"));
    assert!(!printed.contains("SENTINEL"));
    assert!(printed.contains("classical_len: 64"));
    assert!(printed.contains("post_quantum_len: 4627"));
    assert!(printed.contains("a1a1a1a1.."));
    assert!(!printed.contains("Alice"));
    assert!(!printed.contains("178")); // 0xb2, a PQ key byte, in decimal
    assert!(!printed.contains("193")); // 0xc1, a signature byte
    assert!(!printed.contains("82, 73")); // "RI", image bytes
    assert!(!printed.contains("58")); // 0x3a, a hash byte of an original
}

#[test]
fn the_debug_form_of_every_record_names_its_extras() {
    let extras = RecordExtras::new(vec![41], Vec::new()).expect("valid extras");
    let printed = [
        format!(
            "{:?}",
            IdentityDoc {
                extras: extras.clone(),
                ..identity_doc()
            }
        ),
        format!(
            "{:?}",
            DeviceList {
                extras: extras.clone(),
                ..device_list()
            }
        ),
        format!(
            "{:?}",
            Profile {
                extras,
                ..profile()
            }
        ),
    ];
    for (record, printed) in ["IdentityDoc", "DeviceList", "Profile"]
        .iter()
        .zip(&printed)
    {
        assert!(printed.starts_with(record), "{printed}");
        assert!(
            printed.contains("extras: RecordExtras { capabilities: [41], extensions: [] }"),
            "{printed}"
        );
    }
}
