// SPDX-License-Identifier: AGPL-3.0-only
//! The short device fingerprint with real SHA-256 and the real canonical-key
//! check (ADR 0001 section 2.10).
//!
//! The known answers were computed outside this crate, with OpenSSL 4.1.0 and
//! Python 3 `hashlib`, over the label and the 33 key bytes:
//!
//! ```text
//! printf 'pigeon.device-fingerprint.v1' > input.bin
//! printf '<33-byte key in hex>' | xxd -r -p >> input.bin
//! openssl dgst -sha256 input.bin
//! ```
//!
//! and the text with Python `base64.b32encode` of the first 10 bytes, its
//! RFC 4648 alphabet mapped to Crockford's with
//! `str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
//! "0123456789ABCDEFGHJKMNPQRSTVWXYZ")` (the reproduce script is in ADR 0001
//! section 2.10).

use super::*;
use crate::device_auth::DeviceAuthKey;
use crate::error::IdentityKeyError;

/// ADR 0001 section 2.4 vector 1 public key, taken as a device key.
const VECTOR_1_KEY: [u8; 33] = [
    0x05, 0x1d, 0x68, 0x5f, 0xce, 0xea, 0x58, 0xd3, 0xca, 0x53, 0xd9, 0x4d, 0x3f, 0xb8, 0x9e, 0x45,
    0xf4, 0x97, 0x03, 0x12, 0x3e, 0x21, 0x25, 0x1e, 0x7a, 0x04, 0x9c, 0x61, 0xf2, 0xd9, 0x54, 0x76,
    0x62,
];

/// ADR 0001 section 2.4 vector 2 public key, taken as a device key.
const VECTOR_2_KEY: [u8; 33] = [
    0x05, 0xf8, 0x93, 0xc8, 0x50, 0x03, 0x96, 0x83, 0x18, 0x7d, 0xcd, 0x3b, 0x07, 0x69, 0x3a, 0xb5,
    0x8a, 0x15, 0x7a, 0x53, 0x78, 0x57, 0xba, 0xca, 0xb5, 0xfc, 0x38, 0xb2, 0xbe, 0xb4, 0xeb, 0x1f,
    0x6d,
];

/// ADR 0001 section 2.4 vector 3 public key, taken as a device key.
const VECTOR_3_KEY: [u8; 33] = [
    0x05, 0x21, 0xaa, 0x8e, 0x78, 0xfd, 0x25, 0xcb, 0xbd, 0x80, 0x5c, 0x08, 0x7e, 0x1e, 0xd2, 0xdd,
    0x5f, 0x80, 0x11, 0xdf, 0x4e, 0xd2, 0x63, 0xcc, 0xa0, 0xff, 0xbd, 0x9a, 0x60, 0x13, 0x39, 0xaa,
    0x0a,
];

/// (key, first 10 bytes of the SHA-256, text): ADR 0001 section 2.10.
const KNOWN_ANSWERS: [(&[u8; 33], [u8; DEVICE_FINGERPRINT_LEN], &str); 3] = [
    (
        &VECTOR_1_KEY,
        [0x44, 0xe5, 0xc7, 0xec, 0xb8, 0xf8, 0xb2, 0x37, 0x76, 0x41],
        "8KJW-FV5R-Z2S3-EXJ1",
    ),
    (
        &VECTOR_2_KEY,
        [0xbd, 0xd4, 0xb0, 0x99, 0x6d, 0x7b, 0x49, 0xff, 0x62, 0xab],
        "QQAB-16BD-FD4Z-YRNB",
    ),
    (
        &VECTOR_3_KEY,
        [0x01, 0xcb, 0x77, 0x03, 0x3f, 0xfa, 0x9b, 0xd1, 0x4d, 0xe8],
        "075Q-E0SZ-ZADX-2KF8",
    ),
];

/// The vector 2 fingerprint text, the one the non-canonical cases aim at.
const VECTOR_2_TEXT: &str = "QQAB-16BD-FD4Z-YRNB";

fn device_key(bytes: &[u8]) -> DeviceAuthPublicKey {
    DeviceAuthPublicKey::from_serialized(bytes).expect("canonical device key")
}

#[test]
fn the_prefix_is_the_registered_28_ascii_bytes() {
    assert_eq!(DEVICE_FINGERPRINT_PREFIX, b"pigeon.device-fingerprint.v1");
    assert_eq!(DEVICE_FINGERPRINT_PREFIX.len(), 28);
}

#[test]
fn the_fingerprint_of_each_vector_key_is_the_independent_known_answer() {
    for (key, bytes, text) in KNOWN_ANSWERS {
        let fingerprint = DeviceFingerprint::of(&device_key(key));
        assert_eq!(fingerprint.0, bytes, "{text}");
        assert_eq!(fingerprint.to_string(), text);
    }
}

#[test]
fn the_fingerprint_is_the_first_ten_bytes_of_the_prefixed_hash_of_a_fresh_key() {
    let key = DeviceAuthKey::generate_for_tests()
        .expect("key")
        .public_key()
        .expect("public half");
    let mut input = b"pigeon.device-fingerprint.v1".to_vec();
    input.extend_from_slice(&key.serialize());
    assert_eq!(input.len(), 61);
    let digest: [u8; 32] = Sha256::digest(&input).into();
    assert_eq!(DeviceFingerprint::of(&key).0.as_slice(), &digest[..10]);
}

#[test]
fn the_text_walks_the_alphabet_in_value_order() {
    // Bytes from Python `base64.b32decode` of the translated symbols.
    let first_half =
        DeviceFingerprint([0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf]);
    let second_half =
        DeviceFingerprint([0x84, 0x65, 0x3a, 0x56, 0xd7, 0xc6, 0x75, 0xbe, 0x77, 0xdf]);
    assert_eq!(first_half.to_string(), "0123-4567-89AB-CDEF");
    assert_eq!(second_half.to_string(), "GHJK-MNPQ-RSTV-WXYZ");
}

#[test]
fn the_text_of_fixed_byte_strings_is_the_independent_encoding() {
    for (bytes, text) in [
        ([0x00; DEVICE_FINGERPRINT_LEN], "0000-0000-0000-0000"),
        ([0xff; DEVICE_FINGERPRINT_LEN], "ZZZZ-ZZZZ-ZZZZ-ZZZZ"),
        (
            [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09],
            "000G-40R4-0M30-E209",
        ),
        (
            [0x08, 0x42, 0x10, 0x84, 0x21, 0x08, 0x42, 0x10, 0x84, 0x2a],
            "1111-1111-1111-111A",
        ),
    ] {
        assert_eq!(DeviceFingerprint(bytes).to_string(), text);
    }
}

#[test]
fn the_text_is_sixteen_symbols_in_four_groups_of_four() {
    let text = DeviceFingerprint::of(&device_key(&VECTOR_1_KEY)).to_string();
    assert_eq!(text.len(), DEVICE_FINGERPRINT_SYMBOLS + 3);
    let groups: Vec<&str> = text.split(GROUP_SEPARATOR).collect();
    assert_eq!(groups.len(), 4);
    for group in groups {
        assert_eq!(group.len(), SYMBOLS_PER_GROUP);
        assert!(group.bytes().all(|symbol| ALPHABET.contains(&symbol)));
    }
}

#[test]
fn every_one_of_the_eighty_bits_changes_the_text() {
    let base = DeviceFingerprint(KNOWN_ANSWERS[1].1);
    let base_text = base.to_string();
    let mut seen = std::collections::HashSet::new();
    for bit in 0..DEVICE_FINGERPRINT_LEN * BITS_PER_BYTE {
        let mut bytes = base.0;
        bytes[bit / BITS_PER_BYTE] ^= 1 << (bit % BITS_PER_BYTE);
        let text = DeviceFingerprint(bytes).to_string();
        assert_ne!(text, base_text, "bit {bit}");
        assert!(seen.insert(text), "bit {bit} repeats a text");
    }
}

#[test]
fn two_device_keys_have_two_fingerprints() {
    let first = DeviceFingerprint::of(&device_key(&VECTOR_1_KEY));
    let second = DeviceFingerprint::of(&device_key(&VECTOR_2_KEY));
    assert_ne!(first.0, second.0);
    assert_ne!(first.to_string(), second.to_string());
}

#[test]
fn the_fingerprint_is_not_the_truncated_device_address_hash() {
    let key = device_key(&VECTOR_2_KEY);
    assert_ne!(
        DeviceFingerprint::of(&key).0.as_slice(),
        &key.device_address_hash()[..DEVICE_FINGERPRINT_LEN],
        "its own label, not the address hash"
    );
}

/// The vector 2 key with bit 255 set is the second encoding of the same `u`
/// (libsignal masks the bit when it reads the point); with a wrong type byte or
/// a wrong length it is not a key. Each is refused by the canonical check, so
/// it never reaches [`DeviceFingerprint::of`]; hashed raw, the second encoding
/// would show another fingerprint for the same device.
#[test]
fn a_non_canonical_device_key_encoding_is_refused_before_it_can_be_hashed() {
    let mut second_encoding = VECTOR_2_KEY;
    second_encoding[32] |= 0x80;
    let mut wrong_type = VECTOR_2_KEY;
    wrong_type[0] = 0x06;
    let mut trailing_byte = VECTOR_2_KEY.to_vec();
    trailing_byte.push(0x00);
    let small_order_point = {
        let mut bytes = [0_u8; 33];
        bytes[0] = 0x05;
        bytes
    };
    for (encoding, refusal) in [
        (second_encoding.as_slice(), IdentityKeyError::NotCanonical),
        (small_order_point.as_slice(), IdentityKeyError::NotCanonical),
        (wrong_type.as_slice(), IdentityKeyError::BadType),
        (&VECTOR_2_KEY[..32], IdentityKeyError::BadLength),
        (trailing_byte.as_slice(), IdentityKeyError::BadLength),
    ] {
        assert_eq!(
            DeviceAuthPublicKey::from_serialized(encoding)
                .map(|key| DeviceFingerprint::of(&key).to_string()),
            Err(refusal)
        );
    }
    let mut raw = Sha256::new();
    raw.update(DEVICE_FINGERPRINT_PREFIX);
    raw.update(second_encoding);
    let raw_digest: [u8; 32] = raw.finalize().into();
    let mut raw_bytes = [0_u8; DEVICE_FINGERPRINT_LEN];
    raw_bytes.copy_from_slice(&raw_digest[..DEVICE_FINGERPRINT_LEN]);
    assert_ne!(DeviceFingerprint(raw_bytes).to_string(), VECTOR_2_TEXT);
}

/// The only input the fingerprint takes is the validated key type: no byte
/// slice reaches the hasher without the canonical-form check.
const _: fn(&DeviceAuthPublicKey) -> DeviceFingerprint = DeviceFingerprint::of;
