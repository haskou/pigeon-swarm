// SPDX-License-Identifier: AGPL-3.0-only
//! Hexadecimal of bytes: [`encode`] is the one lower-case hex writer of
//! `pigeon-crypto` and `pigeon-store` (device address names, session row names,
//! record names) and is never used for a secret; `digit` is the one digit
//! function for secret bytes (the database key statement, the printed admission
//! token), which does not branch on the value.

use std::fmt::Write as _;

/// The lower-case hexadecimal of `bytes`: two digits per byte, `a` to `f`,
/// no prefix and no separator. The empty slice gives the empty text.
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// What is added to a digit of 10 to 15 on top of `b'0' + nibble` to reach
/// `A` to `F`: the 7 characters between `'9'` and `'A'`.
pub(crate) const UPPER_CASE: u8 = 7;
/// The same for `a` to `f`: the 39 characters between `'9'` and `'a'`.
pub(crate) const LOWER_CASE: u8 = 39;

/// The hex digit of `nibble` (0 to 15), upper or lower case by `letter_offset`
/// ([`UPPER_CASE`] or [`LOWER_CASE`]), without a branch or a table lookup on the
/// secret value: `9 - nibble` wraps for 10 to 15, so its top bit adds the offset.
pub(crate) const fn digit(nibble: u8, letter_offset: u8) -> u8 {
    let letter = (9_u8.wrapping_sub(nibble) >> 7) & 1;
    b'0' + nibble + letter * letter_offset
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_nibble_has_its_upper_and_its_lower_case_digit() {
        for nibble in 0..16_u8 {
            let lower = char::from_digit(u32::from(nibble), 16).expect("digit");
            assert_eq!(char::from(digit(nibble, LOWER_CASE)), lower);
            assert_eq!(
                char::from(digit(nibble, UPPER_CASE)),
                lower.to_ascii_uppercase()
            );
        }
    }

    #[test]
    fn a_byte_is_two_lower_case_digits() {
        assert_eq!(encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }

    #[test]
    fn the_empty_slice_is_the_empty_text() {
        assert_eq!(encode(&[]), "");
    }

    #[test]
    fn every_byte_value_has_its_own_two_digits() {
        let bytes: Vec<u8> = (0..=255).collect();
        let text = encode(&bytes);
        assert_eq!(text.len(), 512);
        // Written out with a digit table, so it does not repeat the code under test.
        let expected: String = bytes
            .iter()
            .flat_map(|byte| {
                [byte >> 4, byte & 0x0F]
                    .map(|nibble| char::from(b"0123456789abcdef"[usize::from(nibble)]))
            })
            .collect();
        assert_eq!(text, expected);
    }
}
