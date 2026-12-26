// SPDX-License-Identifier: AGPL-3.0-only
//! Structural rules of the directory messages (ADR 0014 §2.5 steps 1 and 2,
//! §2.6, §2.8). No cryptography here: the keys and signatures are fixed bytes.

use prost::Message as _;

use crate::identity_records::MAX_RECORD_BYTES;

use super::limits::{
    DEVICE_BUNDLE_CONTENT_BYTES, KYBER_PREKEY_BYTES, MAX_DEVICE_BUNDLE_BYTES,
    MAX_DIRECTORY_MESSAGE_BYTES, MAX_ONE_TIME_PREKEYS_PER_PUBLISH,
    MAX_PUBLISH_PREKEYS_REQUEST_BYTES, ML_KEM_1024_KEY_TYPE, SIGNATURE_BYTES, fits_record_field,
};
use super::*;

/// The whole message the device key signs for `bundle`.
fn bundle_message(bundle: &DeviceBundle) -> Vec<u8> {
    [DEVICE_BUNDLE_DOMAIN.as_bytes(), &bundle.signed_fields()].concat()
}

/// The whole message the device key signs for `batch` at `node_peer_id`.
fn batch_message(
    batch: &PrekeyBatch,
    node_peer_id: &[u8],
) -> Result<Vec<u8>, DirectoryEncodingError> {
    batch
        .signed_fields(node_peer_id)
        .map(|fields| [PREKEY_BATCH_DOMAIN.as_bytes(), &fields].concat())
}

fn bundle() -> DeviceBundle {
    let mut kyber = Box::new([0x22_u8; KYBER_PREKEY_BYTES]);
    kyber[0] = 0x0A;
    DeviceBundle {
        account_id: [0xa0; 32],
        device_id: 3,
        version: 7,
        registration_id: 0x3ffc,
        identity_public_key: [0x05; 33],
        device_auth_public_key: [0x06; 33],
        signed_prekey: SignedPrekey {
            id: 0x00ab_cdef,
            public_key: [0x07; 33],
            signature: [0x11; 64],
        },
        kyber_prekey: KyberPrekey {
            id: 0x0012_3456,
            public_key: kyber,
            signature: [0x33; 64],
        },
        signature: [0x44; 64],
    }
}

fn batch(count: usize) -> PrekeyBatch {
    PrekeyBatch {
        account_id: [0xa0; 32],
        device_id: 3,
        sequence: 9,
        one_time_prekeys: (0..count)
            .map(|index| OneTimePrekey {
                id: u32::try_from(index).expect("small") + 1,
                public_key: [0x05; 33],
            })
            .collect(),
        signature: [0x55; 64],
    }
}

fn bundle_wire() -> wire::DeviceBundle {
    bundle().to_wire().expect("valid")
}

fn batch_wire(count: usize) -> wire::PublishPrekeysRequest {
    batch(count).to_wire().expect("valid")
}

// Size first (ADR 0014 §2.5 step 1, §2.8).

#[test]
fn a_bundle_one_byte_over_its_cap_is_refused_before_decoding() {
    // Not protobuf at all: a decoder that ran first would say `Malformed`.
    let input = vec![0xff; MAX_DEVICE_BUNDLE_BYTES + 1];
    assert_eq!(
        DeviceBundle::decode(&input),
        Err(DirectoryEncodingError::TooLarge {
            len: MAX_DEVICE_BUNDLE_BYTES + 1,
            max: MAX_DEVICE_BUNDLE_BYTES
        })
    );
    assert_eq!(
        DeviceBundle::decode(&input[..MAX_DEVICE_BUNDLE_BYTES]),
        Err(DirectoryEncodingError::Malformed)
    );
}

#[test]
fn a_batch_one_byte_over_its_cap_is_refused_before_decoding() {
    let input = vec![0xff; MAX_PUBLISH_PREKEYS_REQUEST_BYTES + 1];
    assert_eq!(
        PrekeyBatch::decode(&input),
        Err(DirectoryEncodingError::TooLarge {
            len: MAX_PUBLISH_PREKEYS_REQUEST_BYTES + 1,
            max: MAX_PUBLISH_PREKEYS_REQUEST_BYTES
        })
    );
    // The pre-protobuf walk refuses the unknown tag 0xff before prost.
    assert_eq!(
        PrekeyBatch::decode(&input[..MAX_PUBLISH_PREKEYS_REQUEST_BYTES]),
        Err(DirectoryEncodingError::NotCanonical)
    );
}

#[test]
fn a_full_batch_of_the_largest_ids_fits_its_cap() {
    let mut largest = batch(MAX_ONE_TIME_PREKEYS_PER_PUBLISH);
    largest.sequence = u64::MAX;
    for prekey in &mut largest.one_time_prekeys {
        prekey.id = u32::MAX;
    }
    let encoded = largest.encode().expect("valid");
    assert!(encoded.len() <= MAX_PUBLISH_PREKEYS_REQUEST_BYTES);
    assert_eq!(PrekeyBatch::decode(&encoded), Ok(largest));
}

#[test]
fn the_largest_bundle_fits_its_cap_and_has_the_adr_content_size() {
    let mut largest = bundle();
    largest.version = u64::MAX;
    largest.registration_id = u32::MAX;
    largest.signed_prekey.id = u32::MAX;
    largest.kyber_prekey.id = u32::MAX;
    let encoded = largest.encode().expect("valid");
    assert!(encoded.len() <= MAX_DEVICE_BUNDLE_BYTES);
    assert!(encoded.len() > DEVICE_BUNDLE_CONTENT_BYTES);
    assert_eq!(DeviceBundle::decode(&encoded), Ok(largest));
}

// Round trips.

#[test]
fn a_bundle_survives_encode_and_decode() {
    let encoded = bundle().encode().expect("valid");
    assert_eq!(DeviceBundle::decode(&encoded), Ok(bundle()));
}

#[test]
fn a_batch_of_zero_keys_is_valid_and_survives_encode_and_decode() {
    for count in [0, 1, MAX_ONE_TIME_PREKEYS_PER_PUBLISH] {
        let encoded = batch(count).encode().expect("valid");
        assert_eq!(PrekeyBatch::decode(&encoded), Ok(batch(count)), "{count}");
    }
}

// Device id as received (ADR 0014 §2.5 step 2).

#[test]
fn every_device_id_outside_1_to_127_is_refused_as_the_uint32_received() {
    for device_id in [0_u32, 128, 255, 256, 257, 383, u32::MAX] {
        let mut bundle = bundle_wire();
        bundle.device_id = device_id;
        assert_eq!(
            DeviceBundle::decode(&bundle.encode_to_vec()),
            Err(DirectoryEncodingError::InvalidDeviceId(device_id)),
            "bundle {device_id}"
        );
        let mut batch = batch_wire(1);
        batch.device_id = device_id;
        assert_eq!(
            PrekeyBatch::decode(&batch.encode_to_vec()),
            Err(DirectoryEncodingError::InvalidDeviceId(device_id)),
            "batch {device_id}"
        );
    }
}

#[test]
fn device_ids_1_and_127_are_accepted() {
    for device_id in [1_u8, 127] {
        let mut bundle = bundle();
        bundle.device_id = device_id;
        let encoded = bundle.encode().expect("valid");
        assert_eq!(DeviceBundle::decode(&encoded), Ok(bundle));
    }
}

#[test]
fn values_with_an_invalid_device_id_cannot_be_encoded_or_signed() {
    let mut bundle = bundle();
    bundle.device_id = 128;
    assert_eq!(
        bundle.encode(),
        Err(DirectoryEncodingError::InvalidDeviceId(128))
    );
    let mut batch = batch(1);
    batch.device_id = 0;
    assert_eq!(
        batch.signed_fields(b"node"),
        Err(DirectoryEncodingError::InvalidDeviceId(0))
    );
}

// Exact lengths and closed values.

#[test]
fn every_bundle_field_of_the_wrong_length_is_refused() {
    type Change = fn(&mut wire::DeviceBundle);
    let cases: [(DirectoryField, Change); 8] = [
        (DirectoryField::AccountId, |b| b.account_id.push(0)),
        (DirectoryField::IdentityPublicKey, |b| {
            b.identity_public_key.pop();
        }),
        (DirectoryField::DeviceAuthPublicKey, |b| {
            b.device_auth_public_key.push(0);
        }),
        (DirectoryField::SignedPrekeyPublicKey, |b| {
            b.signed_prekey.as_mut().expect("present").public_key.pop();
        }),
        (DirectoryField::SignedPrekeySignature, |b| {
            b.signed_prekey.as_mut().expect("present").signature.push(0);
        }),
        (DirectoryField::KyberPrekeyPublicKey, |b| {
            b.kyber_prekey.as_mut().expect("present").public_key.pop();
        }),
        (DirectoryField::KyberPrekeySignature, |b| {
            b.kyber_prekey.as_mut().expect("present").signature.clear();
        }),
        (DirectoryField::Signature, |b| b.signature.clear()),
    ];
    for (field, change) in cases {
        let mut message = bundle_wire();
        change(&mut message);
        assert!(
            matches!(
                DeviceBundle::decode(&message.encode_to_vec()),
                Err(DirectoryEncodingError::FieldLength { field: refused, .. }) if refused == field
            ),
            "{field}"
        );
    }
}

#[test]
fn a_bundle_without_one_of_its_prekeys_is_refused() {
    let mut message = bundle_wire();
    message.signed_prekey = None;
    assert_eq!(
        DeviceBundle::decode(&message.encode_to_vec()),
        Err(DirectoryEncodingError::Missing(
            DirectoryField::SignedPrekey
        ))
    );
    let mut message = bundle_wire();
    message.kyber_prekey = None;
    assert_eq!(
        DeviceBundle::decode(&message.encode_to_vec()),
        Err(DirectoryEncodingError::Missing(DirectoryField::KyberPrekey))
    );
}

#[test]
fn a_kyber_prekey_of_another_key_type_is_refused() {
    for key_type in [0x00_u8, 0x05, 0x07, 0x09, 0x0B, 0xFF] {
        let mut message = bundle_wire();
        message.kyber_prekey.as_mut().expect("present").public_key[0] = key_type;
        assert_eq!(
            DeviceBundle::decode(&message.encode_to_vec()),
            Err(DirectoryEncodingError::InvalidKyberKeyType(key_type))
        );
    }
}

/// ADR 0012 section 4 card PQ-15: the round-3 `Kyber1024` type byte, which
/// libsignal still reads, is refused by its own variant, on decode and on
/// encode, and only the type byte differs from an accepted bundle.
#[test]
fn a_device_bundle_with_the_kyber1024_type_byte_is_invalid_kyber_key_type() {
    let mut message = bundle_wire();
    assert_eq!(
        message.kyber_prekey.as_ref().expect("present").public_key[0],
        ML_KEM_1024_KEY_TYPE
    );
    assert!(
        DeviceBundle::decode(&message.encode_to_vec()).is_ok(),
        "control"
    );
    message.kyber_prekey.as_mut().expect("present").public_key[0] = 0x08;
    assert_eq!(
        DeviceBundle::decode(&message.encode_to_vec()),
        Err(DirectoryEncodingError::InvalidKyberKeyType(0x08))
    );
    let mut values = bundle();
    values.kyber_prekey.public_key[0] = 0x08;
    assert_eq!(
        values.validate(),
        Err(DirectoryEncodingError::InvalidKyberKeyType(0x08))
    );
    assert_eq!(
        values.encode(),
        Err(DirectoryEncodingError::InvalidKyberKeyType(0x08))
    );
}

#[test]
fn every_batch_field_of_the_wrong_length_is_refused() {
    type Change = fn(&mut wire::PublishPrekeysRequest);
    let cases: [(DirectoryField, Change); 3] = [
        (DirectoryField::AccountId, |b| {
            b.account_id.pop();
        }),
        (DirectoryField::OneTimePrekeyPublicKey, |b| {
            b.one_time_prekeys[0].public_key.push(0);
        }),
        (DirectoryField::Signature, |b| b.signature.push(0)),
    ];
    for (field, change) in cases {
        let mut message = batch_wire(2);
        change(&mut message);
        assert!(
            matches!(
                PrekeyBatch::decode(&message.encode_to_vec()),
                Err(DirectoryEncodingError::FieldLength { field: refused, .. }) if refused == field
            ),
            "{field}"
        );
    }
}

#[test]
fn a_batch_of_101_keys_is_refused_by_count_even_under_the_size_cap() {
    let mut message = batch_wire(MAX_ONE_TIME_PREKEYS_PER_PUBLISH);
    message
        .one_time_prekeys
        .push(message.one_time_prekeys[0].clone());
    let encoded = message.encode_to_vec();
    assert!(encoded.len() <= MAX_PUBLISH_PREKEYS_REQUEST_BYTES);
    assert_eq!(
        PrekeyBatch::decode(&encoded),
        Err(DirectoryEncodingError::TooManyPrekeys {
            count: MAX_ONE_TIME_PREKEYS_PER_PUBLISH + 1,
            max: MAX_ONE_TIME_PREKEYS_PER_PUBLISH
        })
    );
}

// One value, one encoding.

/// The protobuf field tag byte of a length-delimited (`wire type 2`) field.
fn length_delimited_tag(field: u8) -> u8 {
    (field << 3) | 2
}

#[test]
fn an_unknown_field_is_refused_on_both_messages() {
    let mut bundle = bundle().encode().expect("valid");
    bundle.extend_from_slice(&[length_delimited_tag(15), 1, 0]);
    assert_eq!(
        DeviceBundle::decode(&bundle),
        Err(DirectoryEncodingError::NotCanonical)
    );
    let mut batch = batch(1).encode().expect("valid");
    batch.extend_from_slice(&[length_delimited_tag(15), 1, 0]);
    assert_eq!(
        PrekeyBatch::decode(&batch),
        Err(DirectoryEncodingError::NotCanonical)
    );
}

#[test]
fn fields_out_of_order_are_refused() {
    // The signature (field 9) moved in front of everything else.
    let encoded = bundle().encode().expect("valid");
    let signature_field = [
        &[length_delimited_tag(9), 64][..],
        &[0x44; SIGNATURE_BYTES][..],
    ]
    .concat();
    let rest = &encoded[..encoded.len() - signature_field.len()];
    assert_eq!(&encoded[rest.len()..], signature_field.as_slice());
    let reordered = [signature_field.as_slice(), rest].concat();
    assert_eq!(
        DeviceBundle::decode(&reordered),
        Err(DirectoryEncodingError::NotCanonical)
    );
}

#[test]
fn an_explicit_default_is_refused() {
    // `sequence = 0` written out (tag 3, varint 0) where proto3 omits it.
    let mut zero = batch(1);
    zero.sequence = 0;
    let encoded = zero.encode().expect("valid");
    let account_field = 2 + 32;
    let device_field = 2;
    let split = account_field + device_field;
    let explicit = [&encoded[..split], &[0x18, 0x00], &encoded[split..]].concat();
    assert_eq!(
        PrekeyBatch::decode(&explicit),
        Err(DirectoryEncodingError::NotCanonical)
    );
}

#[test]
fn a_padded_varint_is_refused() {
    // `device_id = 3` as the two-byte varint 0x83 0x00.
    let encoded = batch(1).encode().expect("valid");
    let at = 2 + 32;
    assert_eq!(&encoded[at..at + 2], &[0x10, 0x03]);
    let padded = [&encoded[..at], &[0x10, 0x83, 0x00], &encoded[at + 2..]].concat();
    assert_eq!(
        PrekeyBatch::decode(&padded),
        Err(DirectoryEncodingError::NotCanonical)
    );
}

// The signed layouts (ADR 0014 §2.6).

#[test]
fn the_bundle_signed_message_is_the_adr_layout() {
    let bundle = bundle();
    let mut expected = b"pigeon.device-bundle.v1".to_vec();
    expected.extend_from_slice(&[0xa0; 32]);
    expected.push(3);
    expected.extend_from_slice(&7_u64.to_be_bytes());
    expected.extend_from_slice(&0x3ffc_u32.to_be_bytes());
    expected.extend_from_slice(&[0x05; 33]);
    expected.extend_from_slice(&[0x06; 33]);
    expected.extend_from_slice(&[0x00, 0xab, 0xcd, 0xef]);
    expected.extend_from_slice(&[0x07; 33]);
    expected.extend_from_slice(&[0x11; 64]);
    expected.extend_from_slice(&[0x00, 0x12, 0x34, 0x56]);
    expected.extend_from_slice(bundle.kyber_prekey.public_key.as_slice());
    expected.extend_from_slice(&[0x33; 64]);
    assert_eq!(bundle_message(&bundle), expected);
    assert_eq!(
        expected.len(),
        DEVICE_BUNDLE_DOMAIN.as_bytes().len() + DEVICE_BUNDLE_CONTENT_BYTES - SIGNATURE_BYTES
    );
}

#[test]
fn the_bundle_signature_is_not_part_of_its_signed_message() {
    let mut other = bundle();
    other.signature = [0x99; 64];
    assert_eq!(bundle_message(&other), bundle_message(&bundle()));
}

#[test]
fn the_batch_signed_message_is_the_adr_layout() {
    let batch = batch(2);
    let mut expected = b"pigeon.prekey-batch.v1".to_vec();
    expected.push(4);
    expected.extend_from_slice(b"node");
    expected.extend_from_slice(&[0xa0; 32]);
    expected.push(3);
    expected.extend_from_slice(&9_u64.to_be_bytes());
    expected.push(2);
    for id in [1_u32, 2] {
        expected.extend_from_slice(&id.to_be_bytes());
        expected.extend_from_slice(&[0x05; 33]);
    }
    assert_eq!(batch_message(&batch, b"node"), Ok(expected));
}

#[test]
fn a_batch_signed_for_one_node_differs_from_the_same_batch_for_another() {
    let batch = batch(1);
    assert_ne!(
        batch.signed_fields(b"node-a").expect("valid"),
        batch.signed_fields(b"node-b").expect("valid")
    );
    // The length prefix keeps a peer id from absorbing the account id.
    assert_ne!(
        batch.signed_fields(b"node").expect("valid"),
        batch.signed_fields(b"node\xa0").expect("valid")
    );
}

/// The wiring of the peer-id length rule; its case table is in `limits.rs`.
#[test]
fn a_batch_message_for_a_node_peer_id_of_256_bytes_is_refused() {
    assert_eq!(
        batch(1).signed_fields(&[1; 256]),
        Err(DirectoryEncodingError::FieldLength {
            field: DirectoryField::NodePeerId,
            len: 256
        })
    );
}

#[test]
fn the_domains_are_the_registered_strings() {
    assert_eq!(DEVICE_BUNDLE_DOMAIN.as_bytes(), b"pigeon.device-bundle.v1");
    assert_eq!(PREKEY_BATCH_DOMAIN.as_bytes(), b"pigeon.prekey-batch.v1");
}

/// A record one byte over the one record cap, or one that fits the whole
/// message cap but not the `record` field (refused at
/// decode), does not fit.
#[test]
fn a_record_over_the_record_cap_does_not_fit() {
    assert!(fits_record_field(0));
    assert!(fits_record_field(MAX_RECORD_BYTES));
    assert!(!fits_record_field(MAX_RECORD_BYTES + 1));
    assert!(!fits_record_field(MAX_DIRECTORY_MESSAGE_BYTES));
    assert!(!fits_record_field(usize::MAX));
}
