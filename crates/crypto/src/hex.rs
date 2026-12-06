// SPDX-License-Identifier: AGPL-3.0-only
//! Lower-case hexadecimal of public bytes: the one lower-case hex writer of
//! `pigeon-crypto` and `pigeon-store` (device address names, session row names,
//! record names). Never used for a secret.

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

#[cfg(test)]
mod tests {
    use super::*;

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
