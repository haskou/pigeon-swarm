// SPDX-License-Identifier: AGPL-3.0-only
//! How a front end writes text it shows: a received text on a terminal
//! without letting it move the cursor or erase what the front end printed (ADR
//! 0011 section 2.6.4 states the same control rule for the profile text), and
//! public bytes as lower-case hexadecimal.

use std::fmt::Write as _;

use pigeon_proto::identity_records::is_control_character;
use zeroize::Zeroizing;

/// The lower-case hexadecimal of the public `bytes` (account and network ids,
/// card bytes): the one writer of `pigeon_crypto::hex`, so a front end names no
/// crypto crate. Never for a secret.
#[must_use]
pub fn lowercase_hex(bytes: &[u8]) -> String {
    pigeon_crypto::hex::encode(bytes)
}

/// The most bytes one byte of a text can become: `\u{1b}` is six.
const MOST_ESCAPED_BYTES_PER_BYTE: usize = 6;

/// `text` as visible text for a terminal: every C0 or C1 control character
/// other than line feed and tab becomes `\u{..}` and every byte that is not
/// valid UTF-8 becomes `\x..`; all other characters stay as they are.
///
/// The control rule is [`is_control_character`], the one of the profile text.
/// A text without a control character or invalid byte comes back unchanged.
#[must_use]
pub fn escape_for_terminal(text: &[u8]) -> Zeroizing<String> {
    // The worst case once, never a growth: a reallocation frees the old buffer
    // with the plaintext still in it, where `Zeroizing` cannot wipe it. A
    // control character of one byte becomes six (`\u{1b}`), an invalid byte
    // four, so six times the length always fits.
    let mut shown = Zeroizing::new(String::with_capacity(
        text.len().saturating_mul(MOST_ESCAPED_BYTES_PER_BYTE),
    ));
    for chunk in text.utf8_chunks() {
        for character in chunk.valid().chars() {
            if is_control_character(character) && !matches!(character, '\n' | '\t') {
                // A write to a `String` cannot fail.
                let _ = write!(shown, "\\u{{{:x}}}", u32::from(character));
            } else {
                shown.push(character);
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(shown, "\\x{byte:02x}");
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    use super::{escape_for_terminal, lowercase_hex};

    #[test]
    fn hex_is_lower_case_two_digits_per_byte() {
        assert_eq!(lowercase_hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(lowercase_hex(&[]), "");
    }

    #[test]
    fn plain_text_with_line_feed_tab_and_non_ascii_is_unchanged() {
        let text = "hello\tworld\nwie geht's? \u{1f600} \u{202e}";

        assert_eq!(escape_for_terminal(text.as_bytes()).as_str(), text);
    }

    #[test]
    fn the_cursor_up_and_erase_line_sequence_becomes_visible_text() {
        let shown = escape_for_terminal(b"\x1b[1A\x1b[2Ksender: account 00");

        assert_eq!(shown.as_str(), "\\u{1b}[1A\\u{1b}[2Ksender: account 00");
    }

    #[test]
    fn carriage_return_delete_and_c1_controls_are_escaped() {
        let shown = escape_for_terminal("a\r\u{7f}\u{9b}b\u{0}".as_bytes());

        assert_eq!(shown.as_str(), "a\\u{d}\\u{7f}\\u{9b}b\\u{0}");
    }

    #[test]
    fn the_worst_case_is_reserved_once_so_no_buffer_with_text_is_freed() {
        let all_controls = [0x1b_u8; 100];
        let all_invalid = [0xff_u8; 100];
        let plain = [b'a'; 100];

        let controls = escape_for_terminal(&all_controls);
        let invalid = escape_for_terminal(&all_invalid);
        let plain = escape_for_terminal(&plain);

        // A growth would leave a capacity above the one reserved at the start.
        assert_eq!(controls.len(), 600);
        assert_eq!(controls.capacity(), 600);
        assert_eq!(invalid.len(), 400);
        assert_eq!(invalid.capacity(), 600);
        assert_eq!(plain.capacity(), 600);
    }

    #[test]
    fn bytes_that_are_not_utf8_are_shown_as_hex() {
        assert_eq!(escape_for_terminal(b"a\xffb\xc3").as_str(), "a\\xffb\\xc3");
    }
}
