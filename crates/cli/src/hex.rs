// SPDX-License-Identifier: AGPL-3.0-only
//! Lowercase hexadecimal for the public identifiers the CLI prints and reads
//! (network ids, account ids). Never used for a secret.

use std::fmt::Write as _;

/// The lowercase hexadecimal of `bytes`.
pub fn encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
            // Writing to a `String` cannot fail.
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Why a hexadecimal text was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HexError {
    /// There is no digit, or an odd number of them.
    #[error("expected an even number of hexadecimal digits, at least two")]
    Length,
    /// A character is not a hexadecimal digit.
    #[error("expected hexadecimal digits only (0-9, a-f)")]
    Digit,
}

/// The bytes of a hexadecimal text (either case), at least one byte.
///
/// # Errors
/// [`HexError`] for an empty or odd-length text or a character that is not a
/// hexadecimal digit.
pub fn decode(text: &str) -> Result<Vec<u8>, HexError> {
    let digits = text.as_bytes();
    if digits.is_empty() || !digits.len().is_multiple_of(2) {
        return Err(HexError::Length);
    }
    let (pairs, _) = digits.as_chunks::<2>();
    pairs
        .iter()
        .map(|[high, low]| Some((nibble(*high)? << 4) | nibble(*low)?))
        .collect::<Option<Vec<u8>>>()
        .ok_or(HexError::Digit)
}

fn nibble(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_round_trip_through_the_text() {
        let bytes = [0x00, 0x0f, 0xa5, 0xff];
        assert_eq!(encode(&bytes), "000fa5ff");
        assert_eq!(decode("000fa5ff"), Ok(bytes.to_vec()));
    }

    #[test]
    fn upper_case_digits_are_read() {
        assert_eq!(decode("7075626C6963"), Ok(b"public".to_vec()));
    }

    #[test]
    fn an_empty_text_is_refused() {
        assert_eq!(decode(""), Err(HexError::Length));
    }

    #[test]
    fn an_odd_number_of_digits_is_refused() {
        assert_eq!(decode("abc"), Err(HexError::Length));
    }

    #[test]
    fn a_character_that_is_not_a_digit_is_refused() {
        assert_eq!(decode("zz"), Err(HexError::Digit));
        assert_eq!(decode("+1"), Err(HexError::Digit));
    }
}
