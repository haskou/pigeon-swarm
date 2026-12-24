// SPDX-License-Identifier: AGPL-3.0-only
//! The text body rule on real bytes: each refusal and its place in the order,
//! the size edge on both sides, the byte-exact accepted forms and the frozen
//! vector through the whole envelope. No cryptography is involved.

use super::{MAX_TEXT_BYTES, TEXT_BODY_VERSION, TextError, read_text_body, text_body_length};
use crate::payload_envelope::{
    ENVELOPE_VERSION, EnvelopeLayout, MAX_TEXT_BODY_BYTES, PayloadEnvelopeError, PayloadKind,
    check_plan, entry_header,
};

/// A text body: the version byte, then `text`.
fn body(version: u8, text: &[u8]) -> Vec<u8> {
    let mut bytes = vec![version];
    bytes.extend_from_slice(text);
    bytes
}

#[test]
fn the_limit_of_a_text_is_60_000_bytes_and_its_body_has_the_version_byte_more() {
    assert_eq!(MAX_TEXT_BYTES, 60_000);
    assert_eq!(MAX_TEXT_BYTES + 1, MAX_TEXT_BODY_BYTES);
    assert_eq!(TEXT_BODY_VERSION, 0x01);
}

#[test]
fn an_unknown_text_version_is_refused() {
    for version in [0x00, 0x02, 0xFF] {
        assert_eq!(
            read_text_body(&body(version, b"hi")),
            Err(PayloadEnvelopeError::UnknownTextVersion),
            "{version}"
        );
    }
}

#[test]
fn a_text_body_with_a_version_byte_alone_has_no_text() {
    assert_eq!(
        read_text_body(&[TEXT_BODY_VERSION]),
        Err(PayloadEnvelopeError::EmptyText)
    );
}

#[test]
fn a_body_of_no_byte_has_no_text() {
    assert_eq!(read_text_body(&[]), Err(PayloadEnvelopeError::EmptyText));
}

/// Each of these is a form that a lax reader accepts.
const NOT_UTF8: [&[u8]; 7] = [
    &[0x80],                   // a continuation byte alone
    &[0xC0, 0xAF],             // overlong slash, two bytes
    &[0xE0, 0x80, 0xAF],       // overlong slash, three bytes
    &[0xED, 0xA0, 0x80],       // a surrogate half
    &[0xF4, 0x90, 0x80, 0x80], // above U+10FFFF
    &[0xE2, 0x82],             // a sequence cut short
    &[0xFF],                   // never a UTF-8 byte
];

#[test]
fn a_text_that_is_not_strict_utf8_is_refused_by_the_reader() {
    for bad in NOT_UTF8 {
        assert_eq!(
            read_text_body(&body(TEXT_BODY_VERSION, bad)),
            Err(PayloadEnvelopeError::NotUtf8),
            "{bad:02x?}"
        );
    }
}

#[test]
fn a_text_that_is_not_strict_utf8_is_refused_by_the_writer_check() {
    for bad in NOT_UTF8 {
        assert_eq!(text_body_length(bad), Err(TextError::NotUtf8), "{bad:02x?}");
    }
}

#[test]
fn the_largest_text_is_accepted_and_one_byte_more_is_not() {
    let largest = vec![b'x'; MAX_TEXT_BYTES];
    assert_eq!(text_body_length(&largest), Ok(MAX_TEXT_BODY_BYTES));
    assert_eq!(
        read_text_body(&body(TEXT_BODY_VERSION, &largest)).map(str::len),
        Ok(MAX_TEXT_BYTES)
    );
    let too_long = vec![b'x'; MAX_TEXT_BYTES + 1];
    assert_eq!(text_body_length(&too_long), Err(TextError::TooLarge));
    assert_eq!(
        read_text_body(&body(TEXT_BODY_VERSION, &too_long)),
        Err(PayloadEnvelopeError::TextTooLarge)
    );
}

#[test]
fn the_size_is_checked_before_the_utf8_scan() {
    // Every byte is bad UTF-8: a scan first would say NotUtf8.
    let too_long_and_bad = vec![0xFF; MAX_TEXT_BYTES + 1];
    assert_eq!(
        text_body_length(&too_long_and_bad),
        Err(TextError::TooLarge)
    );
    assert_eq!(
        read_text_body(&body(TEXT_BODY_VERSION, &too_long_and_bad)),
        Err(PayloadEnvelopeError::TextTooLarge)
    );
}

#[test]
fn the_size_is_checked_before_the_text_version() {
    let too_long = vec![b'x'; MAX_TEXT_BYTES + 1];
    assert_eq!(
        read_text_body(&body(0x02, &too_long)),
        Err(PayloadEnvelopeError::TextTooLarge)
    );
}

#[test]
fn the_text_version_is_checked_before_the_utf8_scan() {
    assert_eq!(
        read_text_body(&[0x02, 0x80]),
        Err(PayloadEnvelopeError::UnknownTextVersion)
    );
}

#[test]
fn an_empty_text_is_refused_by_the_writer_check() {
    assert_eq!(text_body_length(b""), Err(TextError::Empty));
}

#[test]
fn a_text_is_accepted_byte_exact_with_no_normalization() {
    let texts: [&str; 4] = ["a\0b", "\u{FEFF}first", "\u{202E}rtl", " spaced \n"];
    for text in texts {
        let bytes = body(TEXT_BODY_VERSION, text.as_bytes());
        assert_eq!(read_text_body(&bytes), Ok(text));
        assert_eq!(text_body_length(text.as_bytes()), Ok(bytes.len()));
    }
}

#[test]
fn the_two_forms_of_one_letter_stay_two_texts() {
    // No NFC: the user's bytes are never changed.
    let composed = "\u{E9}";
    let decomposed = "e\u{301}";
    assert_eq!(
        read_text_body(&body(TEXT_BODY_VERSION, composed.as_bytes())),
        Ok(composed)
    );
    assert_eq!(
        read_text_body(&body(TEXT_BODY_VERSION, decomposed.as_bytes())),
        Ok(decomposed)
    );
}

#[test]
fn the_error_of_a_text_names_the_error_of_the_envelope() {
    assert_eq!(
        PayloadEnvelopeError::from(TextError::TooLarge),
        PayloadEnvelopeError::TextTooLarge
    );
    assert_eq!(
        PayloadEnvelopeError::from(TextError::Empty),
        PayloadEnvelopeError::EmptyText
    );
    assert_eq!(
        PayloadEnvelopeError::from(TextError::NotUtf8),
        PayloadEnvelopeError::NotUtf8
    );
}

/// Frozen vector (ADR 0012 row V21): the text `hi` as one envelope: the
/// envelope version, the text kind, the length 3, the text version, `hi`, then
/// its message id entry (kind `0x0E`, length 16, sixteen bytes of `0xAB`) and
/// its sender time entry (kind `0x10`, length 8, the milliseconds
/// `0x0000018e23f14c00`). Changing a byte of it is a new envelope or text
/// version.
const HI_VECTOR: [u8; 43] = [
    0x01, 0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0x68, 0x69, 0x0E, 0x00, 0x00, 0x00, 0x10, 0xAB, 0xAB,
    0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0x10, 0x00,
    0x00, 0x00, 0x08, 0x00, 0x00, 0x01, 0x8E, 0x23, 0xF1, 0x4C, 0x00,
];

#[test]
fn the_frozen_text_vector_round_trips() {
    let wire = &HI_VECTOR[..];
    let body_length = text_body_length(b"hi").unwrap();
    assert_eq!(
        check_plan(&[
            (PayloadKind::Text, body_length),
            (PayloadKind::MessageId, 16),
            (PayloadKind::SenderTime, 8),
        ]),
        Ok(wire.len())
    );
    let mut written = vec![ENVELOPE_VERSION];
    written.extend_from_slice(&entry_header(PayloadKind::Text, body_length).unwrap());
    written.push(TEXT_BODY_VERSION);
    written.extend_from_slice(b"hi");
    written.extend_from_slice(&entry_header(PayloadKind::MessageId, 16).unwrap());
    written.extend_from_slice(&[0xAB; 16]);
    written.extend_from_slice(&entry_header(PayloadKind::SenderTime, 8).unwrap());
    written.extend_from_slice(&1_710_000_000_000_u64.to_be_bytes());
    assert_eq!(written, wire);

    let layout = EnvelopeLayout::locate(wire).unwrap();
    let text_body = layout.body(PayloadKind::Text, wire).unwrap();
    assert_eq!(read_text_body(text_body), Ok("hi"));
}
