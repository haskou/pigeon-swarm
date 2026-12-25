// SPDX-License-Identifier: AGPL-3.0-only
//! A network id as a flag gives it: the hexadecimal of its 1 to 255 bytes.

use pigeon_proto::identity_records::NetworkId;

/// The network id that `text` writes in hexadecimal, or `None` when it is not
/// 1 to 255 bytes of hexadecimal.
pub(super) fn from_hex(text: &str) -> Option<NetworkId> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = digits.as_chunks::<2>();
    let bytes = pairs
        .iter()
        .map(|[high, low]| Some(nibble(*high)? * 16 + nibble(*low)?))
        .collect::<Option<Vec<u8>>>()?;
    NetworkId::new(bytes).ok()
}

/// As [`from_hex`] for an id in its one text form, lowercase: an uppercase
/// digit is refused.
pub(super) fn from_lowercase_hex(text: &str) -> Option<NetworkId> {
    if text.bytes().any(|digit| digit.is_ascii_uppercase()) {
        return None;
    }
    from_hex(text)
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
    fn each_digit_has_its_place_in_the_byte() {
        let bytes = |text| from_hex(text).map(|id| id.as_bytes().to_vec());
        assert_eq!(bytes("00"), Some(vec![0x00]));
        assert_eq!(bytes("0f"), Some(vec![0x0f]));
        assert_eq!(bytes("f0"), Some(vec![0xf0]));
        assert_eq!(bytes("ff"), Some(vec![0xff]));
        assert_eq!(bytes("000ff0ff"), Some(vec![0x00, 0x0f, 0xf0, 0xff]));
    }

    #[test]
    fn a_digit_that_is_not_hexadecimal_is_refused_in_either_place() {
        for text in ["g0", "0g", "00g0", "000g", " 0", "0 ", "+1", "0"] {
            assert_eq!(from_hex(text), None, "{text:?}");
        }
    }
}
