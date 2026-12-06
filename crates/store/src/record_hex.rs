// SPDX-License-Identifier: AGPL-3.0-only
//! The strict reading of a record name made of hex: every record family that
//! names a row after bytes writes the name with `pigeon_crypto::hex::encode`
//! and reads it back with [`unhex`].
//!
//! One value has one name. Hex is written lower case only and read back
//! strictly: upper case, odd lengths and non-hex digits are refused, so a
//! record cannot hide under a second spelling of its name.

/// The bytes of lower-case hex `text`, or `None` for anything else.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    pairs
        .iter()
        .map(|&[high, low]| Some(digit(high)? * 16 + digit(low)?))
        .collect()
}

/// The value of one lower-case hex digit.
const fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use pigeon_crypto::hex;

    use super::*;

    #[test]
    fn lower_case_hex_is_read_back_to_its_bytes() {
        assert_eq!(unhex("00abff"), Some(vec![0x00, 0xab, 0xff]));
        assert_eq!(unhex(&hex::encode(&[0x12, 0xcd])), Some(vec![0x12, 0xcd]));
    }

    #[test]
    fn upper_case_odd_length_and_non_hex_are_refused() {
        assert_eq!(unhex("00ABff"), None);
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("zz"), None);
        assert_eq!(unhex("+1"), None);
    }
}
