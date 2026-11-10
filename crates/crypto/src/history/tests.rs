// SPDX-License-Identifier: AGPL-3.0-only
//! Unit tests of the history header (ADR 0019 sections 2.5, 2.7 and 2.9). The
//! frozen vectors and the negative cases of the vector file are in
//! `tests/it/history_header.rs`.

use super::error::HistoryError;
use super::{
    CIPHER_ID, FORMAT_VERSION, HEADER_LEN, HistoryHeader, KEY_VERSION, MIN_CIPHER_ID,
    MIN_FORMAT_VERSION, MIN_KEY_VERSION, OBJECT_ID_LEN,
};

const OBJECT_ID: [u8; OBJECT_ID_LEN] = [0xA5; OBJECT_ID_LEN];

/// Names that would mean this module derives or encrypts something. Key
/// derivation belongs to the module that takes a `&HistoryHeader`.
const KEY_DERIVATION_NAMES: [&str; 6] = ["Hkdf", "hkdf", "sha2", "Sha256", "signal_crypto", "hmac"];

fn names_a_key_derivation(source: &str) -> bool {
    KEY_DERIVATION_NAMES
        .iter()
        .any(|name| source.contains(name))
}

#[test]
fn the_floors_and_the_newest_values_are_the_ones_of_adr_0019() {
    assert_eq!(
        (MIN_FORMAT_VERSION, MIN_CIPHER_ID, MIN_KEY_VERSION),
        (1, 1, 1)
    );
    assert_eq!((FORMAT_VERSION, CIPHER_ID, KEY_VERSION), (1, 1, 1));
    assert_eq!(HEADER_LEN, 35);
}

#[test]
fn the_current_header_has_the_layout_of_section_2_5() {
    let bytes = HistoryHeader::current(OBJECT_ID).to_bytes();
    assert_eq!(bytes[..3], [1, 1, 1]);
    assert_eq!(bytes[3..], OBJECT_ID);
}

#[test]
fn a_header_survives_encode_then_parse() {
    let header = HistoryHeader::current(OBJECT_ID);
    assert_eq!(HistoryHeader::parse(&header.to_bytes()), Ok(header));
}

#[test]
fn the_accessors_return_what_was_parsed() {
    let header = HistoryHeader::current(OBJECT_ID);
    assert_eq!(header.format_version(), FORMAT_VERSION);
    assert_eq!(header.cipher_id(), CIPHER_ID);
    assert_eq!(header.key_version(), KEY_VERSION);
    assert_eq!(header.object_id(), &OBJECT_ID);
}

#[test]
fn parse_reads_the_format_version_before_the_length() {
    assert_eq!(
        HistoryHeader::parse(&[0]),
        Err(HistoryError::FormatVersionBelowFloor)
    );
    assert_eq!(
        HistoryHeader::parse(&[2]),
        Err(HistoryError::FormatVersionUnknown)
    );
    assert_eq!(HistoryHeader::parse(&[1]), Err(HistoryError::Malformed));
}

#[test]
fn parse_checks_the_length_before_the_cipher_and_the_key_version() {
    let mut short = HistoryHeader::current(OBJECT_ID).to_bytes()[..HEADER_LEN - 1].to_vec();
    short[1] = 0;
    short[2] = 9;
    assert_eq!(HistoryHeader::parse(&short), Err(HistoryError::Malformed));
}

#[test]
fn parse_checks_the_cipher_before_the_key_version() {
    let mut bytes = HistoryHeader::current(OBJECT_ID).to_bytes();
    bytes[1] = 2;
    bytes[2] = 0;
    assert_eq!(
        HistoryHeader::parse(&bytes),
        Err(HistoryError::CipherUnknown)
    );
}

#[test]
fn parse_checks_the_format_version_before_the_cipher() {
    let mut bytes = HistoryHeader::current(OBJECT_ID).to_bytes();
    bytes[0] = 0;
    bytes[1] = 2;
    assert_eq!(
        HistoryHeader::parse(&bytes),
        Err(HistoryError::FormatVersionBelowFloor)
    );
}

#[test]
fn from_parts_refuses_the_same_values_in_the_same_order() {
    let id = OBJECT_ID;
    assert_eq!(
        HistoryHeader::from_parts(0, 0, 0, id),
        Err(HistoryError::FormatVersionBelowFloor)
    );
    assert_eq!(
        HistoryHeader::from_parts(2, 2, 2, id),
        Err(HistoryError::FormatVersionUnknown)
    );
    assert_eq!(
        HistoryHeader::from_parts(1, 0, 2, id),
        Err(HistoryError::CipherBelowFloor)
    );
    assert_eq!(
        HistoryHeader::from_parts(1, 2, 0, id),
        Err(HistoryError::CipherUnknown)
    );
    assert_eq!(
        HistoryHeader::from_parts(1, 1, 0, id),
        Err(HistoryError::KeyVersionBelowFloor)
    );
    assert_eq!(
        HistoryHeader::from_parts(1, 1, 2, id),
        Err(HistoryError::KeyVersionUnknown)
    );
    assert_eq!(
        HistoryHeader::from_parts(1, 1, 1, id),
        Ok(HistoryHeader::current(id))
    );
}

#[test]
fn the_header_module_derives_no_key() {
    let source = include_str!("../history.rs");
    let (production, _tests) = source
        .split_once("#[cfg(test)]\nmod tests;")
        .expect("the test module is declared at the end of the file");
    assert!(
        !names_a_key_derivation(production),
        "history.rs must not derive keys; the derivation takes a `&HistoryHeader`"
    );
}

#[test]
fn the_key_derivation_scan_fires_on_a_planted_derivation() {
    assert!(names_a_key_derivation(
        "let prk = Hkdf::<Sha256>::from_prk(key);"
    ));
    assert!(names_a_key_derivation(
        "use signal_crypto::Aes256GcmEncryption;"
    ));
    assert!(!names_a_key_derivation(
        "let header = HistoryHeader::parse(bytes)?;"
    ));
}
