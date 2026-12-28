// SPDX-License-Identifier: AGPL-3.0-only
//! A network id as a flag gives it: the lowercase hexadecimal of its 1 to 255 bytes.

use clap::Arg;
use pigeon_proto::identity_records::{MAX_NETWORK_ID_BYTES, NetworkId};

/// The value of `--network` is not a network id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("a network id is 1 to {MAX_NETWORK_ID_BYTES} bytes written as lowercase hexadecimal")]
pub(super) struct BadNetworkId;

/// The identifier and the long form of `--network`.
pub(super) const NETWORK: &str = "network";

/// `--network` of a command, which works on one of the networks of the node.
pub(super) fn argument(help: &'static str) -> Arg {
    Arg::new(NETWORK)
        .long(NETWORK)
        .value_name("NETWORK_ID")
        .value_parser(|text: &str| from_hex(text).ok_or(BadNetworkId))
        .help(help)
}

/// The network id that `text` writes in its one text form, or `None` when it is not
/// 1 to 255 bytes of lowercase hexadecimal.
pub(super) fn from_hex(text: &str) -> Option<NetworkId> {
    NetworkId::new(bytes_of(text)?).ok()
}

/// The bytes that `text` writes, two lowercase hexadecimal digits for each.
pub(super) fn bytes_of(text: &str) -> Option<Vec<u8>> {
    let digits = text.as_bytes();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let (pairs, _) = digits.as_chunks::<2>();
    pairs
        .iter()
        .map(|[high, low]| Some(nibble(*high)? * 16 + nibble(*low)?))
        .collect()
}

fn nibble(digit: u8) -> Option<u8> {
    Some(char::from(digit))
        .filter(|digit| !digit.is_ascii_uppercase())?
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

    #[test]
    fn an_uppercase_digit_is_refused_so_an_id_has_one_text_form() {
        for text in ["0F", "F0", "00Ab"] {
            assert_eq!(from_hex(text), None, "{text:?}");
        }
    }
}
