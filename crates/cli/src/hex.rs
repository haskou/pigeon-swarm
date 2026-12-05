// SPDX-License-Identifier: AGPL-3.0-only
//! Hexadecimal text the CLI reads (network ids, account ids), either case. It
//! writes none: the one lower-case writer is `pigeon_sdk::lowercase_hex`.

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
    fn the_text_the_sdk_writes_is_read_back() {
        let bytes = [0x00, 0x0f, 0xa5, 0xff];
        assert_eq!(
            decode(&pigeon_sdk::lowercase_hex(&bytes)),
            Ok(bytes.to_vec())
        );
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
