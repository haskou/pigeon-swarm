// SPDX-License-Identifier: AGPL-3.0-only
//! The rules of the free-form text of a `Profile`: its display name and its bio
//! (ADR 0011 section 2.6.4, "Caps" and "Text rule").
//!
//! The caps come first and cost no scan: bytes, then Unicode scalar values
//! (`str::chars`, never graphemes). The text rule refuses control characters,
//! so a front end that prints a contact's text to a terminal cannot be made to
//! rewrite it with an escape sequence. Bidirectional controls stay allowed
//! (right-to-left text is real use); the UI isolates them. No normalization
//! rule: the signed bytes are signed as they are.

use super::error::{RecordEncodingError, RecordField};
use super::limits::{MAX_BIO_BYTES, MAX_BIO_CHARS, MAX_DISPLAY_NAME_BYTES};

/// The line feed, the one control character a bio may hold.
const LINE_FEED: char = '\n';

/// A display name: at most [`MAX_DISPLAY_NAME_BYTES`] bytes and no control
/// character.
pub(super) fn check_display_name(name: &str) -> Result<(), RecordEncodingError> {
    if name.len() > MAX_DISPLAY_NAME_BYTES {
        return Err(RecordEncodingError::FieldLength {
            field: RecordField::DisplayName,
            len: name.len(),
        });
    }
    check_characters(name, RecordField::DisplayName, |_| false)
}

/// A bio: at most [`MAX_BIO_BYTES`] bytes, at most [`MAX_BIO_CHARS`] scalar
/// values, and no control character but the line feed.
pub(super) fn check_bio(bio: &str) -> Result<(), RecordEncodingError> {
    if bio.len() > MAX_BIO_BYTES {
        return Err(RecordEncodingError::FieldLength {
            field: RecordField::Bio,
            len: bio.len(),
        });
    }
    let chars = bio.chars().count();
    if chars > MAX_BIO_CHARS {
        return Err(RecordEncodingError::TextTooLong {
            field: RecordField::Bio,
            chars,
            max: MAX_BIO_CHARS,
        });
    }
    check_characters(bio, RecordField::Bio, |character| character == LINE_FEED)
}

/// Whether `character` is a C0 control (U+0000 to U+001F), DEL or a C1 control
/// (U+007F to U+009F): the one rule of every text a front end may print to a
/// terminal, shared by the profile text rule and the display of received text.
#[must_use]
pub const fn is_control_character(character: char) -> bool {
    matches!(character, '\u{0000}'..='\u{001F}' | '\u{007F}'..='\u{009F}')
}

/// Refuses the first control character of `text` that `allowed` does not pass.
fn check_characters(
    text: &str,
    field: RecordField,
    allowed: impl Fn(char) -> bool,
) -> Result<(), RecordEncodingError> {
    if text
        .chars()
        .any(|character| is_control_character(character) && !allowed(character))
    {
        return Err(RecordEncodingError::ForbiddenCharacter { field });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::is_control_character;

    #[test]
    fn the_control_ranges_end_exactly_at_their_edges() {
        for control in ['\u{0}', '\u{1b}', '\u{1f}', '\u{7f}', '\u{80}', '\u{9f}'] {
            assert!(is_control_character(control), "{control:?} is a control");
        }
        for plain in [' ', '~', '\u{a0}', 'é', '\u{202e}', '\u{1f600}'] {
            assert!(!is_control_character(plain), "{plain:?} is not a control");
        }
    }
}
