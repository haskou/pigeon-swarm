// SPDX-License-Identifier: AGPL-3.0-only
//! The tests of the Crockford codec: they moved with it from the linking code
//! and keep their vectors.

use zeroize::Zeroizing;

use super::{ALPHABET, decode, encode, symbol_char, symbol_count_for, symbol_value, write_grouped};

fn values(text: &str) -> Vec<u8> {
    text.chars().map(|c| symbol_value(c).unwrap()).collect()
}

/// The bytes `decode` gives back, copied out so that a test compares them
/// with plain literals (the wiping buffer itself is checked below).
fn decoded(symbols: &[u8]) -> Option<Vec<u8>> {
    decode(symbols).map(|bytes| bytes.to_vec())
}

#[test]
fn five_bytes_make_eight_symbols_and_come_back_unchanged() {
    let bytes = [0xDE, 0xAD, 0xBE, 0xEF, 0x42];
    let text = encode(&bytes);
    assert_eq!(text.len(), 8);
    assert_eq!(decoded(&values(&text)), Some(bytes.to_vec()));
}

#[test]
fn every_length_to_a_few_hundred_bytes_round_trips() {
    for length in 0..400_usize {
        let bytes: Vec<u8> = (0..length)
            .map(|i| u8::try_from(i * 7 % 256).unwrap())
            .collect();
        let text = encode(&bytes);
        assert_eq!(text.len(), symbol_count_for(length));
        assert_eq!(decoded(&values(&text)), Some(bytes), "length {length}");
    }
}

#[test]
fn a_known_value_has_the_text_of_the_alphabet() {
    // 0xFF 0xFF: 11111 11111 11111 1(0000) -> Z Z Z G (10000 = 16).
    assert_eq!(encode(&[0xFF, 0xFF]).as_str(), "ZZZG");
    assert_eq!(encode(&[0x00]).as_str(), "00");
    assert_eq!(encode(&[]).as_str(), "");
}

#[test]
fn a_padding_bit_that_is_not_zero_is_refused() {
    // "ZZZG" is 0xFFFF; "ZZZH" (10001) sets a padding bit in the last symbol.
    assert_eq!(decoded(&values("ZZZG")), Some(vec![0xFF, 0xFF]));
    assert_eq!(decoded(&values("ZZZH")), None);
}

#[test]
fn a_whole_symbol_of_padding_is_refused() {
    // Two bytes need four symbols; six decode to three bytes, which need
    // only five, so the sixth is a whole symbol of padding.
    assert_eq!(decoded(&values("ZZZG00")), None);
    assert_eq!(decoded(&values("ZZZG0")), Some(vec![0xFF, 0xFF, 0x00]));
    // One symbol carries no byte at all.
    assert_eq!(decoded(&values("0")), None);
}

#[test]
fn a_symbol_outside_the_alphabet_has_no_value() {
    for refused in ['I', 'L', 'O', 'U', 'i', 'l', 'o', 'u', '-', ' ', '\u{ff21}'] {
        assert_eq!(symbol_value(refused), None, "{refused:?}");
    }
}

/// The first 10 bytes of the SHA-256 of the device keys of ADR 0001 section
/// 2.4 vectors 1 to 3 and the fingerprint text of each: the literals of
/// `crates/crypto/src/device_fingerprint/tests.rs` (`KNOWN_ANSWERS`), computed
/// outside the crate.
const FINGERPRINT_VECTORS: [([u8; 10], &str); 3] = [
    (
        [0x44, 0xe5, 0xc7, 0xec, 0xb8, 0xf8, 0xb2, 0x37, 0x76, 0x41],
        "8KJW-FV5R-Z2S3-EXJ1",
    ),
    (
        [0xbd, 0xd4, 0xb0, 0x99, 0x6d, 0x7b, 0x49, 0xff, 0x62, 0xab],
        "QQAB-16BD-FD4Z-YRNB",
    ),
    (
        [0x01, 0xcb, 0x77, 0x03, 0x3f, 0xfa, 0x9b, 0xd1, 0x4d, 0xe8],
        "075Q-E0SZ-ZADX-2KF8",
    ),
];

/// `bytes` encoded by this module, in groups of four symbols joined by `-`:
/// the shape of a device fingerprint text.
fn grouped(bytes: &[u8]) -> String {
    let mut text = String::new();
    write_grouped(&mut text, bytes).expect("a String takes every write");
    text
}

#[test]
fn the_grouped_writer_joins_groups_of_four_symbols_with_a_dash_and_leaves_a_short_last_group() {
    assert_eq!(grouped(&[]), "");
    assert_eq!(grouped(&[0x00]), "00");
    assert_eq!(grouped(&[0x00, 0x44, 0x32, 0x14]), "0123-450");
    assert_eq!(grouped(&[0x00, 0x44, 0x32, 0x14, 0xc7]), "0123-4567");
    assert_eq!(
        grouped(&[0x00, 0x44, 0x32, 0x14, 0xc7, 0x42]),
        "0123-4567-88"
    );
}

#[test]
fn the_encoder_renders_the_device_fingerprint_text_identically() {
    for (hash_prefix, text) in FINGERPRINT_VECTORS {
        assert_eq!(grouped(&hash_prefix), text);
    }
}

#[test]
fn every_symbol_renders_as_in_the_fingerprint_vectors() {
    // The bytes and texts of `first_half` and `second_half` in
    // `crates/crypto/src/device_fingerprint/tests.rs`: between them the 32
    // symbols in value order.
    let first_half = [0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf];
    let second_half = [0x84, 0x65, 0x3a, 0x56, 0xd7, 0xc6, 0x75, 0xbe, 0x77, 0xdf];
    assert_eq!(grouped(&first_half), "0123-4567-89AB-CDEF");
    assert_eq!(grouped(&second_half), "GHJK-MNPQ-RSTV-WXYZ");
}

#[test]
fn either_case_has_the_same_value() {
    for (index, &symbol) in ALPHABET.iter().enumerate() {
        let upper = char::from(symbol);
        let lower = upper.to_ascii_lowercase();
        assert_eq!(symbol_value(upper), u8::try_from(index).ok());
        assert_eq!(symbol_value(lower), u8::try_from(index).ok());
    }
}

#[test]
fn the_encoder_hands_back_a_wiping_buffer() {
    // The annotation is the proof: a plain `String` return does not compile.
    let text: Zeroizing<String> = encode(&[0xDE, 0xAD, 0xBE, 0xEF, 0x42]);
    assert_eq!(text.len(), 8);
}

#[test]
fn the_encoder_buffer_is_never_regrown() {
    for length in 0..400_usize {
        let bytes = vec![0xA5_u8; length];
        let text = encode(&bytes);
        assert_eq!(text.capacity(), text.len(), "length {length}");
    }
}

#[test]
fn the_decoder_hands_back_a_wiping_buffer() {
    // The annotation is the proof: a plain `Vec` return does not compile.
    let bytes: Option<Zeroizing<Vec<u8>>> = decode(&values("ZZZG"));
    assert_eq!(bytes.map(|bytes| bytes.to_vec()), Some(vec![0xFF, 0xFF]));
}

#[test]
fn the_decoder_buffer_is_never_regrown() {
    for length in 0..400_usize {
        let text = encode(&vec![0x5A_u8; length]);
        let bytes = decode(&values(&text)).unwrap();
        assert_eq!(bytes.len(), length);
        assert_eq!(bytes.capacity(), bytes.len(), "length {length}");
    }
}

#[test]
fn a_symbol_char_is_the_alphabet_entry_of_the_low_five_bits() {
    for (index, &symbol) in ALPHABET.iter().enumerate() {
        let value = u8::try_from(index).unwrap();
        assert_eq!(symbol_char(value), char::from(symbol));
        assert_eq!(symbol_char(value | 0x20), char::from(symbol));
        assert_eq!(symbol_value(symbol_char(value)), Some(value));
    }
}
