// SPDX-License-Identifier: AGPL-3.0-only
//! The locator payload of a hybrid kind: its one encoding, and every payload
//! outside it refused. The payloads are written by hand here, never through
//! the encoder under test.

use super::*;

const REJECTED: FactorSourceError = FactorSourceError::KeyLost(KeyLossReason::KeyRejected);
const FAULT: FactorSourceError = FactorSourceError::Temporary(TemporaryReason::AdapterFault);

/// Where the length of the P-256 key file stands.
const ECDH_LENGTH_AT: usize = 1568;

fn ciphertext() -> [u8; 1568] {
    core::array::from_fn(|at| u8::try_from(at % 251).expect("below 251"))
}

/// `ciphertext ‖ length ‖ ecdh ‖ length ‖ kem`.
fn payload(ecdh: &[u8], kem: &[u8]) -> Vec<u8> {
    let mut bytes = ciphertext().to_vec();
    for key_file in [ecdh, kem] {
        let length = u16::try_from(key_file.len()).expect("a test key file");
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(key_file);
    }
    bytes
}

/// A payload with key files of 200 and 300 bytes: both lengths have a
/// different high and low byte, so a swapped byte order is seen.
fn valid() -> Vec<u8> {
    payload(&[0xE1; 200], &[0xE2; 300])
}

fn decode_error(bytes: Vec<u8>) -> Option<FactorSourceError> {
    HybridLocator::decode(&KeyLocator::new(bytes)).err()
}

/// Every refusal below starts from this payload, so it is refused for its
/// change alone.
#[track_caller]
fn assert_the_valid_payload_is_read() {
    assert_eq!(decode_error(valid()), None, "the unchanged payload");
}

#[test]
fn a_payload_is_read_into_its_three_parts() {
    let locator = KeyLocator::new(valid());
    let read = HybridLocator::decode(&locator).expect("the payload of a key");
    assert_eq!(read.ciphertext(), &ciphertext());
    assert_eq!(read.ecdh_key_file(), &[0xE1; 200]);
    assert_eq!(read.kem_key_file(), &[0xE2; 300]);
}

/// The two limits are reached and one byte is enough, in both directions.
#[test]
fn the_encoder_writes_the_one_encoding_at_the_limits_too() {
    for (ecdh, kem) in [(1, 1), (200, 300), (1024, 1), (1, 5120), (1024, 5120)] {
        let (ecdh, kem) = (vec![0xE1; ecdh], vec![0xE2; kem]);
        let sizes = (ecdh.len(), kem.len());
        let locator = HybridLocator::encode(&ciphertext(), &ecdh, &kem);
        let locator = locator.unwrap_or_else(|error| panic!("{sizes:?}: {error:?}"));
        assert!(locator.bytes() == payload(&ecdh, &kem), "{sizes:?}");
        assert_eq!(decode_error(payload(&ecdh, &kem)), None, "{sizes:?}");
    }
}

#[test]
fn an_empty_or_oversized_key_file_is_an_adapter_fault_at_creation() {
    for (ecdh, kem) in [
        (0, 1),
        (1, 0),
        (1025, 1),
        (1, 5121),
        (65_536, 1),
        (1, 65_536),
    ] {
        assert_eq!(
            HybridLocator::encode(&ciphertext(), &vec![1; ecdh], &vec![1; kem]).err(),
            Some(FAULT),
            "P-256 {ecdh}, ML-KEM {kem}"
        );
    }
}

#[test]
fn an_empty_payload_is_refused() {
    assert_the_valid_payload_is_read();
    assert_eq!(decode_error(Vec::new()), Some(REJECTED));
}

#[test]
fn a_payload_cut_at_any_byte_is_refused() {
    assert_the_valid_payload_is_read();
    let whole = valid();
    for length in 0..whole.len() {
        let cut = whole[..length].to_vec();
        assert_eq!(decode_error(cut), Some(REJECTED), "{length} bytes");
    }
}

#[test]
fn a_byte_after_the_last_key_file_is_refused() {
    assert_the_valid_payload_is_read();
    for trailing in [0x00, 0xE2] {
        let mut bytes = valid();
        bytes.push(trailing);
        assert_eq!(decode_error(bytes), Some(REJECTED), "{trailing:#04x}");
    }
}

#[test]
fn an_empty_p256_key_file_is_refused() {
    assert_the_valid_payload_is_read();
    assert_eq!(decode_error(payload(&[], &[0xE2; 300])), Some(REJECTED));
}

#[test]
fn an_empty_kem_key_file_is_refused() {
    assert_the_valid_payload_is_read();
    assert_eq!(decode_error(payload(&[0xE1; 200], &[])), Some(REJECTED));
}

/// All the bytes are there, so only the limit refuses them.
#[test]
fn a_p256_key_file_above_its_limit_is_refused() {
    assert_the_valid_payload_is_read();
    let bytes = payload(&[0xE1; 1025], &[0xE2; 300]);
    assert_eq!(decode_error(bytes), Some(REJECTED));
}

#[test]
fn a_kem_key_file_above_its_limit_is_refused() {
    assert_the_valid_payload_is_read();
    let bytes = payload(&[0xE1; 200], &[0xE2; 5121]);
    assert_eq!(decode_error(bytes), Some(REJECTED));
}

/// A length one below or one above the key file it stands for, for each of the
/// two, and the largest length.
#[test]
fn a_length_that_is_not_the_one_of_its_key_file_is_refused() {
    assert_the_valid_payload_is_read();
    let kem_length_at = ECDH_LENGTH_AT + 2 + 200;
    for (at, length) in [
        (ECDH_LENGTH_AT, 199_u16),
        (ECDH_LENGTH_AT, 201),
        (ECDH_LENGTH_AT, u16::MAX),
        (kem_length_at, 299),
        (kem_length_at, 301),
        (kem_length_at, u16::MAX),
    ] {
        let mut bytes = valid();
        bytes[at..at + 2].copy_from_slice(&length.to_be_bytes());
        assert_eq!(decode_error(bytes), Some(REJECTED), "{length} at {at}");
    }
}

/// The lengths are big-endian: the same payload with little-endian lengths is
/// not a second encoding.
#[test]
fn a_payload_with_little_endian_lengths_is_refused() {
    assert_the_valid_payload_is_read();
    let mut bytes = valid();
    bytes[ECDH_LENGTH_AT..ECDH_LENGTH_AT + 2].copy_from_slice(&200_u16.to_le_bytes());
    let kem_length_at = ECDH_LENGTH_AT + 2 + 200;
    bytes[kem_length_at..kem_length_at + 2].copy_from_slice(&300_u16.to_le_bytes());
    assert_eq!(decode_error(bytes), Some(REJECTED));
}
