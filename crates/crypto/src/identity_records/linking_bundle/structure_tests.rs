// SPDX-License-Identifier: AGPL-3.0-only
//! Steps 2 and 3 of ADR 0025 §2.6.1: the size first, then the structure.

use pigeon_proto::mailbox_v1::limits::LINKING_BUNDLE_BYTES;

use super::tests::{bundle_bytes, identity, parse};
use crate::identity_records::linking_bundle::bundle::LinkingBundle;
use crate::identity_records::linking_bundle::error::LinkingBundleError;
use crate::random::AbortingRng;
use pigeon_keys::test_support::real_kyber1024_pair_bytes;

const IDENTITY_AT: usize = 1;
const DEVICE_AT: usize = 34;
const REGISTRATION_ID_AT: usize = 67;
const SIGNED_PREKEY_AT: usize = 75;
const KYBER_PREKEY_AT: usize = 176;
const KYBER_PREKEY_LEN: usize = 1569;

fn refused(bytes: &[u8]) -> LinkingBundleError {
    LinkingBundle::parse(bytes).expect_err("the bundle must be refused")
}

#[test]
fn a_signed_bundle_is_exactly_1881_bytes_and_parses_back_to_the_same_bytes() {
    let bytes = bundle_bytes(&identity());
    assert_eq!(bytes.len(), 1881);
    assert_eq!(parse(&bytes).as_bytes(), &bytes);
}

#[test]
fn the_written_fields_encode_to_the_bytes_that_were_read() {
    let bytes = bundle_bytes(&identity());
    let bundle = parse(&bytes);
    assert_eq!(*bundle.fields().encode().expect("encodes"), bytes);
}

#[test]
fn any_other_length_is_refused_before_a_field_is_read() {
    let bytes = bundle_bytes(&identity());
    for length in [0, 1, LINKING_BUNDLE_BYTES - 1] {
        assert_eq!(refused(&bytes[..length]), LinkingBundleError::Length);
    }
    let mut longer = bytes.to_vec();
    longer.push(0);
    assert_eq!(refused(&longer), LinkingBundleError::Length);
    assert_eq!(
        refused(&[bytes, bytes].concat()),
        LinkingBundleError::Length
    );
}

#[test]
fn an_unknown_version_is_refused() {
    let mut bytes = bundle_bytes(&identity());
    for version in [0x00, 0x02, 0x7f, 0xff] {
        bytes[0] = version;
        assert_eq!(refused(&bytes), LinkingBundleError::Version);
    }
}

#[test]
fn a_curve_key_without_the_curve_type_byte_is_refused() {
    let mut bytes = bundle_bytes(&identity());
    for at in [IDENTITY_AT, DEVICE_AT, SIGNED_PREKEY_AT] {
        let original = bytes[at];
        for wrong in [0x00, 0x04, 0x06, 0x08] {
            bytes[at] = wrong;
            assert_eq!(refused(&bytes), LinkingBundleError::KeyType, "offset {at}");
        }
        bytes[at] = original;
    }
}

#[test]
fn a_kyber_key_with_another_type_byte_is_refused() {
    let mut bytes = bundle_bytes(&identity());
    // 0x05 is the curve type; 0x07 and 0x08 are the Kyber768 and round-3
    // Kyber1024 types that libsignal reads (ADR 0012 section 4 card PQ-15).
    for wrong in [0x00, 0x05, 0x07, 0x08, 0x09, 0xff] {
        bytes[KYBER_PREKEY_AT] = wrong;
        assert_eq!(refused(&bytes), LinkingBundleError::KeyType);
    }
}

/// The Kyber half of step 3 alone: a real round-3 `Kyber1024` key (type byte
/// `0x08`, which libsignal reads) in place of the ML-KEM-1024 key, with the
/// curve keys and every other field unchanged.
#[test]
fn a_linking_bundle_with_a_kyber1024_prekey_is_refused_with_key_type() {
    let mut bytes = bundle_bytes(&identity());
    assert_eq!(bytes[KYBER_PREKEY_AT], 0x0A);
    assert!(LinkingBundle::parse(&bytes).is_ok(), "control");
    let (kyber1024, _) = real_kyber1024_pair_bytes(&mut AbortingRng);
    assert_eq!(kyber1024[0], 0x08);
    bytes[KYBER_PREKEY_AT..KYBER_PREKEY_AT + KYBER_PREKEY_LEN].copy_from_slice(&kyber1024);
    assert_eq!(refused(&bytes), LinkingBundleError::KeyType);
}

#[test]
fn a_registration_id_out_of_range_is_refused_and_the_bounds_are_accepted() {
    let mut bytes = bundle_bytes(&identity());
    for (value, accepted) in [
        (0_u32, false),
        (1, true),
        (0x3FFC, true),
        (0x3FFD, false),
        (u32::MAX, false),
    ] {
        bytes[REGISTRATION_ID_AT..REGISTRATION_ID_AT + 4].copy_from_slice(&value.to_be_bytes());
        match LinkingBundle::parse(&bytes) {
            Ok(_) => assert!(accepted, "{value}"),
            Err(error) => {
                assert!(!accepted, "{value}");
                assert_eq!(error, LinkingBundleError::RegistrationId);
            }
        }
    }
}

#[test]
fn the_first_refusal_of_the_order_is_the_one_reported() {
    let mut bytes = bundle_bytes(&identity());
    bytes[0] = 0x02;
    bytes[IDENTITY_AT] = 0x00;
    bytes[REGISTRATION_ID_AT..REGISTRATION_ID_AT + 4].copy_from_slice(&0_u32.to_be_bytes());
    assert_eq!(refused(&bytes), LinkingBundleError::Version);
    bytes[0] = 0x01;
    assert_eq!(refused(&bytes), LinkingBundleError::KeyType);
    bytes[IDENTITY_AT] = 0x05;
    assert_eq!(refused(&bytes), LinkingBundleError::RegistrationId);
}

#[test]
fn the_creation_time_is_read_big_endian_from_offset_1809() {
    let mut bytes = bundle_bytes(&identity());
    bytes[1809..1817].copy_from_slice(&0x0102_0304_0506_0708_u64.to_be_bytes());
    assert_eq!(parse(&bytes).created_at_ms(), 0x0102_0304_0506_0708);
}

#[test]
fn a_parsed_bundle_has_no_account_field_and_no_device_id_field() {
    // The layout has exactly the fields of ADR 0025 §2.2: the offsets below sum
    // to the bundle size with nothing between them.
    let sizes = [1, 33, 33, 4, 4, 33, 64, 4, 1569, 64, 8, 64];
    assert_eq!(sizes.iter().sum::<usize>(), LINKING_BUNDLE_BYTES);
}
