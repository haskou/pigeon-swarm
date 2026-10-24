// SPDX-License-Identifier: AGPL-3.0-only
//! The header cases of ADR 0019 (sections 2.5, 2.7 and 2.9) through the public
//! API only, driven by the `negative` list of `docs/adr/vectors/0019-history-v1.json`.
//!
//! The cases that need a key, a chunk or the plaintext cap (tag failures, extension,
//! vector E, the object-id and size checks, the 280 single-bit flips run through the
//! AEAD) belong to the seal and open card; this file proves that every other case
//! gets its listed error from the header alone, before any key derivation exists to
//! be reached, and that the list in the file and the two tables below agree in both
//! directions.

// Integration tests are separate crates, so the `allow-*-in-tests` keys of
// `clippy.toml` do not reach their helper functions (PS-111): a failed setup
// is a test failure, so panicking is the right behaviour here.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::BTreeSet;

use pigeon_crypto::history::error::HistoryError;
use pigeon_crypto::history::{
    CIPHER_ID, FORMAT_VERSION, HEADER_LEN, HistoryHeader, KEY_VERSION, OBJECT_ID_LEN,
};
use serde_json::Value;
use support::{from_hex, hex};

/// The frozen vectors of ADR 0019, read at run time: `include_str!` may not reach
/// outside the crate directory (source-scope guard).
const VECTORS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/adr/vectors/0019-history-v1.json"
);

fn vector_file() -> Value {
    let text = std::fs::read_to_string(VECTORS_PATH).expect("the vector file is checked in");
    serde_json::from_str(&text).expect("the vector file is JSON")
}

/// Bytes of vector `name`, field `field`.
fn vector_bytes(name: &str, field: &str) -> Vec<u8> {
    let file = vector_file();
    let vector = file["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .find(|vector| vector["name"] == name)
        .expect("vector present");
    from_hex(vector[field].as_str().expect("hex field"))
}

fn vector_a() -> Vec<u8> {
    vector_bytes("A", "object")
}

fn with_byte(mut bytes: Vec<u8>, at: usize, value: u8) -> Vec<u8> {
    bytes[at] = value;
    bytes
}

/// What the header alone says about one object.
type Outcome = Result<(), HistoryError>;

fn header_outcome(object: &[u8]) -> Outcome {
    HistoryHeader::parse(object).map(|_| ())
}

/// The `negative` cases decided by the header alone: the case text, the object,
/// and what the header check says. A case whose header is fine (`Ok`) is refused
/// later, by the body checks of the seal and open card.
fn header_cases() -> Vec<(&'static str, Vec<u8>, Outcome)> {
    let a = vector_a;
    vec![
        ("empty input", vec![], Err(HistoryError::Malformed)),
        (
            "A with byte 0 (format version) set to 0x00",
            with_byte(a(), 0, 0),
            Err(HistoryError::FormatVersionBelowFloor),
        ),
        (
            "A with byte 0 (format version) set to 0x02",
            with_byte(a(), 0, 2),
            Err(HistoryError::FormatVersionUnknown),
        ),
        (
            "the single byte 0x02",
            vec![2],
            Err(HistoryError::FormatVersionUnknown),
        ),
        (
            "A with byte 1 (cipher id) set to 0x00",
            with_byte(a(), 1, 0),
            Err(HistoryError::CipherBelowFloor),
        ),
        (
            "A with byte 1 (cipher id) set to 0x02",
            with_byte(a(), 1, 2),
            Err(HistoryError::CipherUnknown),
        ),
        (
            "A with byte 2 (key version) set to 0x00",
            with_byte(a(), 2, 0),
            Err(HistoryError::KeyVersionBelowFloor),
        ),
        (
            "A with byte 2 (key version) set to 0x02",
            with_byte(a(), 2, 2),
            Err(HistoryError::KeyVersionUnknown),
        ),
        (
            "first 34 bytes of A",
            a()[..34].to_vec(),
            Err(HistoryError::Malformed),
        ),
        (
            "first 35 bytes of A (header, no body)",
            a()[..35].to_vec(),
            Ok(()),
        ),
        (
            "first 50 bytes of A (body of 15 bytes)",
            a()[..50].to_vec(),
            Ok(()),
        ),
    ]
}

/// The other `negative` cases: each needs the body, a key or a cap, so it is
/// proved by the seal and open card. Their headers are valid.
const DEFERRED_TO_SEAL_AND_OPEN: [&str; 15] = [
    "A with byte 3 (first object id byte) xor 0x01",
    "A with byte 35 (first ciphertext byte) xor 0x01",
    "A with its last byte (tag) xor 0x01",
    "A without its last byte",
    "D without its final chunk",
    "D without its middle chunk",
    "D with chunks 0 and 1 swapped",
    "D with chunk 0 in place of chunk 1",
    "C followed by a copy of its final chunk (extension)",
    "D followed by a copy of its final chunk (extension)",
    "header of D followed by the body of C",
    "E (non_canonical)",
    "A opened with the expected object id of B",
    "D opened with a plaintext cap of 131171 bytes",
    "each of the 280 single-bit flips of A's header, AEAD run anyway (object key and AAD from the edited header, and also original key with edited AAD)",
];

fn listed_error_name(error: HistoryError) -> &'static str {
    match error {
        HistoryError::Malformed => "Malformed",
        HistoryError::FormatVersionBelowFloor => "FormatVersionBelowFloor",
        HistoryError::FormatVersionUnknown => "FormatVersionUnknown",
        HistoryError::CipherBelowFloor => "CipherBelowFloor",
        HistoryError::CipherUnknown => "CipherUnknown",
        HistoryError::KeyVersionBelowFloor => "KeyVersionBelowFloor",
        HistoryError::KeyVersionUnknown => "KeyVersionUnknown",
    }
}

#[test]
fn the_two_tables_cover_the_negative_list_of_the_vector_file_in_both_directions() {
    let file = vector_file();
    let in_file: Vec<&str> = file["negative"]
        .as_array()
        .expect("negative list")
        .iter()
        .map(|case| case["case"].as_str().expect("case text"))
        .collect();
    let mut ours: Vec<&str> = header_cases().iter().map(|(case, _, _)| *case).collect();
    ours.extend(DEFERRED_TO_SEAL_AND_OPEN);
    assert_eq!(in_file.len(), 26, "the vector file lists 26 negative cases");
    assert_eq!(ours.len(), in_file.len());
    let in_file: BTreeSet<&str> = in_file.into_iter().collect();
    let ours: BTreeSet<&str> = ours.into_iter().collect();
    assert_eq!(in_file.len(), 26, "no duplicate case text in the file");
    assert_eq!(in_file, ours);
}

#[test]
fn each_header_case_gets_the_error_that_the_vector_file_lists() {
    let file = vector_file();
    let listed = file["negative"].as_array().expect("negative list");
    for (case, object, outcome) in header_cases() {
        let expected = listed
            .iter()
            .find(|entry| entry["case"] == case)
            .and_then(|entry| entry["expected"].as_str())
            .expect("the case is in the file");
        match outcome {
            Err(error) => assert_eq!(listed_error_name(error), expected, "{case}: table"),
            Ok(()) => assert!(
                ["Malformed", "AuthenticationFailed"].contains(&expected),
                "{case}: an accepted header is refused later"
            ),
        }
        assert_eq!(header_outcome(&object), outcome, "{case}");
    }
}

#[test]
fn every_value_of_the_three_version_bytes_gets_below_floor_ok_or_unknown() {
    for value in 0..=u8::MAX {
        let (format, cipher, key) = (
            header_outcome(&with_byte(vector_a(), 0, value)),
            header_outcome(&with_byte(vector_a(), 1, value)),
            header_outcome(&with_byte(vector_a(), 2, value)),
        );
        let expected = |below, unknown| match value {
            0 => Err(below),
            1 => Ok(()),
            _ => Err(unknown),
        };
        assert_eq!(
            format,
            expected(
                HistoryError::FormatVersionBelowFloor,
                HistoryError::FormatVersionUnknown
            ),
            "format version {value}"
        );
        assert_eq!(
            cipher,
            expected(HistoryError::CipherBelowFloor, HistoryError::CipherUnknown),
            "cipher id {value}"
        );
        assert_eq!(
            key,
            expected(
                HistoryError::KeyVersionBelowFloor,
                HistoryError::KeyVersionUnknown
            ),
            "key version {value}"
        );
    }
}

#[test]
fn the_six_version_refusals_are_six_distinct_errors() {
    let refusals: BTreeSet<&str> = [
        with_byte(vector_a(), 0, 0),
        with_byte(vector_a(), 0, 2),
        with_byte(vector_a(), 1, 0),
        with_byte(vector_a(), 1, 2),
        with_byte(vector_a(), 2, 0),
        with_byte(vector_a(), 2, 2),
    ]
    .iter()
    .map(|object| listed_error_name(header_outcome(object).expect_err("refused")))
    .collect();
    assert_eq!(refusals.len(), 6);
}

#[test]
fn only_the_flips_of_the_three_version_bytes_are_refused_by_the_header_alone() {
    // ADR 0019 section 2.9 test 3, the public-reader half: a flipped bit in the
    // format version, the cipher id or the key version is refused as above. The
    // other 256 flips (the object id) leave a valid header; the AEAD catches them
    // in the seal and open card (the 560-run part of the test).
    let object = vector_a();
    let mut refused = 0;
    let mut accepted = 0;
    for bit in 0..HEADER_LEN * 8 {
        let mut flipped = object.clone();
        flipped[bit / 8] ^= 1 << (bit % 8);
        match header_outcome(&flipped) {
            Ok(()) => accepted += 1,
            Err(error) => {
                assert!(bit < 24, "bit {bit} refused with {error:?}");
                refused += 1;
            }
        }
    }
    assert_eq!((refused, accepted), (24, 256));
}

#[test]
fn the_header_of_vector_a_parses_and_encodes_to_the_same_35_bytes() {
    let object = vector_a();
    let header = HistoryHeader::parse(&object).expect("vector A");
    assert_eq!(header.to_bytes().to_vec(), object[..HEADER_LEN]);
    assert_eq!(header.to_bytes().to_vec(), vector_bytes("A", "header"));
    assert_eq!(
        (
            header.format_version(),
            header.cipher_id(),
            header.key_version()
        ),
        (FORMAT_VERSION, CIPHER_ID, KEY_VERSION)
    );
    assert_eq!(header.object_id()[..], object[3..HEADER_LEN]);
}

#[test]
fn the_current_header_of_every_vector_encodes_to_the_vector_header() {
    for name in ["A", "B", "C", "D"] {
        let expected = vector_bytes(name, "header");
        let object_id: [u8; OBJECT_ID_LEN] = expected[3..].try_into().expect("32 bytes");
        assert_eq!(
            HistoryHeader::current(object_id).to_bytes().to_vec(),
            expected,
            "vector {name}: {}",
            hex(&expected)
        );
    }
}

#[test]
fn encoding_refuses_a_below_floor_and_an_unknown_value_of_each_field() {
    let id = [7_u8; OBJECT_ID_LEN];
    let cases = [
        ((0, 1, 1), HistoryError::FormatVersionBelowFloor),
        ((2, 1, 1), HistoryError::FormatVersionUnknown),
        ((1, 0, 1), HistoryError::CipherBelowFloor),
        ((1, 2, 1), HistoryError::CipherUnknown),
        ((1, 1, 0), HistoryError::KeyVersionBelowFloor),
        ((1, 1, 2), HistoryError::KeyVersionUnknown),
    ];
    for ((format, cipher, key), expected) in cases {
        assert_eq!(
            HistoryHeader::from_parts(format, cipher, key, id),
            Err(expected),
            "({format}, {cipher}, {key})"
        );
    }
}

#[test]
fn the_errors_name_the_problem_and_carry_no_input_byte() {
    let object = with_byte(vector_a(), 1, 0xEE);
    let error = HistoryHeader::parse(&object).expect_err("unknown cipher");
    let shown = format!("{error} {error:?}");
    assert!(!shown.contains("ee") && !shown.contains("EE") && !shown.contains("238"));
}
