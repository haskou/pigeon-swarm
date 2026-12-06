// SPDX-License-Identifier: AGPL-3.0-only
//! The bio and the text rules of a `Profile` (ADR 0011 section 2.6.4): the two
//! caps, the control-character rule of the bio and of the display name, and the
//! canonical form of the one field a `Profile` gained.

use super::*;

fn with_bio(bio: &str) -> Profile {
    Profile {
        bio: bio.to_owned(),
        ..profile()
    }
}

fn with_name(name: &str) -> Profile {
    Profile {
        display_name: name.to_owned(),
        ..profile()
    }
}

/// A canonical record of an empty bio, to which the cases append bytes.
fn empty_bio_record() -> Vec<u8> {
    signed(empty_profile()).encode().expect("encode")
}

/// The tag of field 13 (`bio`), length-delimited.
const BIO_TAG: u8 = 0x6a;

fn bio_error(field: RecordField) -> Result<Vec<u8>, RecordEncodingError> {
    Err(RecordEncodingError::ForbiddenCharacter { field })
}

#[test]
fn a_bio_exactly_at_each_cap_round_trips() {
    let at_char_cap = signed(with_bio(&"a".repeat(MAX_BIO_CHARS)));
    let at_byte_cap = signed(with_bio(&"\u{1F600}".repeat(MAX_BIO_CHARS)));
    assert_eq!(at_byte_cap.fields.bio.len(), MAX_BIO_BYTES);
    for record in [at_char_cap, at_byte_cap] {
        let bytes = record.encode().expect("encode");
        assert_eq!(Signed::<Profile>::decode(&bytes), Ok(record));
    }
}

#[test]
fn a_bio_one_byte_over_the_byte_cap_is_refused_before_the_characters_are_counted() {
    // 761 ASCII bytes are also 761 characters: only the byte check can name the length.
    let long = with_bio(&"a".repeat(MAX_BIO_BYTES + 1));
    let expected = RecordEncodingError::FieldLength {
        field: RecordField::Bio,
        len: MAX_BIO_BYTES + 1,
    };
    assert_eq!(long.signed_message(), Err(expected));
    assert_eq!(signed(long).encode(), Err(expected));
}

#[test]
fn a_bio_one_character_over_the_character_cap_is_refused_within_the_byte_cap() {
    // 191 two-byte characters are 382 bytes, well inside the byte cap.
    let long = with_bio(&"\u{e9}".repeat(MAX_BIO_CHARS + 1));
    assert_eq!(
        long.signed_message(),
        Err(RecordEncodingError::TextTooLong {
            field: RecordField::Bio,
            chars: MAX_BIO_CHARS + 1,
            max: MAX_BIO_CHARS
        })
    );
}

#[test]
fn a_received_bio_over_either_cap_is_refused_at_decode() {
    let over_bytes = wire::Profile {
        bio: "a".repeat(MAX_BIO_BYTES + 1),
        ..profile_wire()
    };
    let over_chars = wire::Profile {
        bio: "\u{e9}".repeat(MAX_BIO_CHARS + 1),
        ..profile_wire()
    };
    assert_eq!(
        Signed::<Profile>::decode(&encoded(&over_bytes)),
        Err(RecordEncodingError::FieldLength {
            field: RecordField::Bio,
            len: MAX_BIO_BYTES + 1
        })
    );
    assert_eq!(
        Signed::<Profile>::decode(&encoded(&over_chars)),
        Err(RecordEncodingError::TextTooLong {
            field: RecordField::Bio,
            chars: MAX_BIO_CHARS + 1,
            max: MAX_BIO_CHARS
        })
    );
}

#[test]
fn an_explicit_empty_bio_is_not_canonical() {
    let mut bytes = empty_bio_record();
    bytes.extend_from_slice(&[BIO_TAG, 0x00]);
    assert!(wire::Profile::decode(bytes.as_slice()).is_ok());
    assert_eq!(
        Signed::<Profile>::decode(&bytes),
        Err(RecordEncodingError::NotCanonical)
    );
}

#[test]
fn a_bio_written_twice_is_not_canonical() {
    let mut bytes = signed(with_bio("a")).encode().expect("encode");
    bytes.extend_from_slice(&[BIO_TAG, 0x01, b'b']);
    assert_eq!(
        wire::Profile::decode(bytes.as_slice())
            .expect("protobuf keeps the last")
            .bio,
        "b"
    );
    assert_eq!(
        Signed::<Profile>::decode(&bytes),
        Err(RecordEncodingError::NotCanonical)
    );
}

#[test]
fn a_padded_bio_length_is_not_canonical() {
    let mut bytes = empty_bio_record();
    bytes.extend_from_slice(&[BIO_TAG, 0x81, 0x00, b'a']);
    assert_eq!(
        Signed::<Profile>::decode(&bytes),
        Err(RecordEncodingError::NotCanonical)
    );
}

#[test]
fn a_field_after_the_bio_is_not_canonical() {
    let mut bytes = signed(with_bio("a")).encode().expect("encode");
    bytes.extend_from_slice(&[0x72, 0x00]); // field 14, which no Profile defines
    assert_eq!(
        Signed::<Profile>::decode(&bytes),
        Err(RecordEncodingError::NotCanonical)
    );
}

#[test]
fn a_bio_that_is_not_utf8_is_malformed() {
    let mut bytes = encoded(&wire::Profile {
        bio: "ab".to_owned(),
        ..profile_wire()
    });
    let bio_at = bytes.len() - 2; // the bio is the last field written
    bytes[bio_at] = 0xff;
    assert_eq!(
        Signed::<Profile>::decode(&bytes),
        Err(RecordEncodingError::Malformed)
    );
}

#[test]
fn a_bio_may_hold_a_line_feed_but_no_other_control_character() {
    assert!(with_bio("one\ntwo").signed_message().is_ok());
    for control in ['\u{0}', '\t', '\r', '\u{1b}', '\u{7f}', '\u{85}', '\u{9f}'] {
        assert_eq!(
            with_bio(&format!("a{control}b")).signed_message(),
            bio_error(RecordField::Bio),
            "U+{:04X}",
            u32::from(control)
        );
    }
}

#[test]
fn the_characters_next_to_the_control_ranges_are_accepted() {
    // U+00A0 follows the C1 range, U+0020 the C0 range, U+202E is a bidirectional control.
    for character in ['\u{20}', '\u{a0}', '\u{202e}', '\u{2028}'] {
        assert!(
            with_bio(&format!("a{character}b")).signed_message().is_ok(),
            "bio U+{:04X}",
            u32::from(character)
        );
        assert!(
            with_name(&format!("a{character}b"))
                .signed_message()
                .is_ok(),
            "name U+{:04X}",
            u32::from(character)
        );
    }
}

#[test]
fn a_display_name_holds_no_control_character_at_all() {
    for control in ['\n', '\u{0}', '\r', '\u{1b}', '\u{7f}', '\u{80}', '\u{9f}'] {
        assert_eq!(
            with_name(&format!("a{control}b")).signed_message(),
            bio_error(RecordField::DisplayName),
            "U+{:04X}",
            u32::from(control)
        );
    }
}

#[test]
fn a_received_record_with_a_control_character_in_either_text_is_refused() {
    let escape_in_bio = wire::Profile {
        bio: "\u{1b}[2J".to_owned(),
        ..profile_wire()
    };
    let line_feed_in_name = wire::Profile {
        display_name: "a\nb".to_owned(),
        ..profile_wire()
    };
    assert_eq!(
        Signed::<Profile>::decode(&encoded(&escape_in_bio)),
        Err(RecordEncodingError::ForbiddenCharacter {
            field: RecordField::Bio
        })
    );
    assert_eq!(
        Signed::<Profile>::decode(&encoded(&line_feed_in_name)),
        Err(RecordEncodingError::ForbiddenCharacter {
            field: RecordField::DisplayName
        })
    );
}

/// A layout that skipped the bio would sign both profiles to the same bytes.
#[test]
fn the_bio_is_inside_the_signed_message() {
    assert_ne!(
        with_bio("one").signed_message(),
        with_bio("two").signed_message()
    );
    assert_ne!(
        empty_profile().signed_message(),
        with_bio("one").signed_message()
    );
}
