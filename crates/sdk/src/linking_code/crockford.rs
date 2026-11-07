// SPDX-License-Identifier: AGPL-3.0-only
//! Crockford base32 as the text of the linking code uses it (ADR 0025 section
//! 2.4): the bytes read as one big-endian bit string, five bits per symbol, the
//! alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, the last symbol padded with
//! zero bits, no check symbol.
//!
//! This is an encoding, not a primitive (spec section 3.6.4 uses the same
//! alphabet for account numbers). It is strict where the code needs one text
//! per payload: a whole symbol of padding is refused, and so is any padding
//! bit that is not zero. Letters fold only by case; `I`, `L`, `O` and `U` are
//! outside the alphabet and are refused, never read as another symbol.
//!
//! The linking code carries a secret nonce, so every buffer this module hands
//! back is a [`Zeroizing`] one, allocated once at its final size: `Zeroizing`
//! wipes only the allocation it holds, and a buffer that grew would leave the
//! abandoned copies behind (PS-960, SL-HOLD-PS960 H5 and H7).

use zeroize::Zeroizing;

/// The 32 symbols, in value order (Crockford's alphabet: no `I`, `L`, `O`, `U`).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Bits carried by one symbol.
const BITS_PER_SYMBOL: usize = 5;

/// Bits in one byte.
const BITS_PER_BYTE: usize = 8;

/// The value (0 to 31) of `character` in either case, or `None` outside the
/// alphabet.
pub(super) fn symbol_value(character: char) -> Option<u8> {
    let upper = u8::try_from(character.to_ascii_uppercase()).ok()?;
    let position = ALPHABET.iter().position(|&symbol| symbol == upper)?;
    u8::try_from(position).ok()
}

/// The symbol of `value` (0 to 31 only), for tests that edit a text.
#[cfg(test)]
pub(super) fn symbol_char(value: u8) -> char {
    symbol_at(u16::from(value))
}

/// Encodes `bytes` as upper-case symbols, in a buffer that is wiped on drop and
/// whose capacity is its final length.
pub(super) fn encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(symbol_count_for(bytes.len())));
    let mut buffer: u16 = 0;
    let mut buffered_bits = 0_usize;
    for &byte in bytes {
        buffer = (buffer << BITS_PER_BYTE) | u16::from(byte);
        buffered_bits += BITS_PER_BYTE;
        while buffered_bits >= BITS_PER_SYMBOL {
            buffered_bits -= BITS_PER_SYMBOL;
            text.push(symbol_at(buffer >> buffered_bits));
            buffer &= (1 << buffered_bits) - 1;
        }
    }
    if buffered_bits > 0 {
        text.push(symbol_at(buffer << (BITS_PER_SYMBOL - buffered_bits)));
    }
    text
}

/// The symbol of the low five bits of `value`.
fn symbol_at(value: u16) -> char {
    let index = usize::from(value) & ((1 << BITS_PER_SYMBOL) - 1);
    char::from(ALPHABET[index])
}

/// How many symbols encode `byte_count` bytes: `ceil(8 n / 5)`.
const fn symbol_count_for(byte_count: usize) -> usize {
    (byte_count * BITS_PER_BYTE).div_ceil(BITS_PER_SYMBOL)
}

/// Decodes `symbols` (values 0 to 31) into bytes, or `None` when the text is
/// not the one canonical encoding of some byte string.
///
/// With `s` symbols the decoded length is `floor(5 s / 8)`. The text is refused
/// when `s` is not `ceil(8 n / 5)` for that `n` (a whole symbol of padding) or
/// when a padding bit is not zero.
///
/// The bytes are in a buffer that is wiped on drop, also on a refusal half way,
/// and whose capacity is its final length.
pub(super) fn decode(symbols: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let byte_count = symbols.len() * BITS_PER_SYMBOL / BITS_PER_BYTE;
    if symbols.len() != symbol_count_for(byte_count) {
        return None;
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(byte_count));
    let mut buffer: u16 = 0;
    let mut buffered_bits = 0_usize;
    for &symbol in symbols {
        if symbol >= 32 {
            return None;
        }
        buffer = (buffer << BITS_PER_SYMBOL) | u16::from(symbol);
        buffered_bits += BITS_PER_SYMBOL;
        if buffered_bits >= BITS_PER_BYTE {
            buffered_bits -= BITS_PER_BYTE;
            bytes.push(u8::try_from(buffer >> buffered_bits).ok()?);
            buffer &= (1 << buffered_bits) - 1;
        }
    }
    (buffer == 0).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &str) -> Vec<u8> {
        text.chars().map(|c| symbol_value(c).unwrap()).collect()
    }

    /// The bytes `decode` gives back, copied out so that a test compares them
    /// with plain literals (the wiping buffer itself is checked below).
    fn decoded(symbols: &[u8]) -> Option<Vec<u8>> {
        decode(symbols).map(|bytes| bytes.to_vec())
    }

    #[test]
    fn five_bytes_make_eight_symbols_and_come_back_unchanged() {
        let bytes = [0xDE, 0xAD, 0xBE, 0xEF, 0x42];
        let text = encode(&bytes);
        assert_eq!(text.len(), 8);
        assert_eq!(decoded(&values(&text)), Some(bytes.to_vec()));
    }

    #[test]
    fn every_length_to_a_few_hundred_bytes_round_trips() {
        for length in 0..400_usize {
            let bytes: Vec<u8> = (0..length)
                .map(|i| u8::try_from(i * 7 % 256).unwrap())
                .collect();
            let text = encode(&bytes);
            assert_eq!(text.len(), symbol_count_for(length));
            assert_eq!(decoded(&values(&text)), Some(bytes), "length {length}");
        }
    }

    #[test]
    fn a_known_value_has_the_text_of_the_alphabet() {
        // 0xFF 0xFF: 11111 11111 11111 1(0000) -> Z Z Z G (10000 = 16).
        assert_eq!(encode(&[0xFF, 0xFF]).as_str(), "ZZZG");
        assert_eq!(encode(&[0x00]).as_str(), "00");
        assert_eq!(encode(&[]).as_str(), "");
    }

    #[test]
    fn a_padding_bit_that_is_not_zero_is_refused() {
        // "ZZZG" is 0xFFFF; "ZZZH" (10001) sets a padding bit in the last symbol.
        assert_eq!(decoded(&values("ZZZG")), Some(vec![0xFF, 0xFF]));
        assert_eq!(decoded(&values("ZZZH")), None);
    }

    #[test]
    fn a_whole_symbol_of_padding_is_refused() {
        // Two bytes need four symbols; six decode to three bytes, which need
        // only five, so the sixth is a whole symbol of padding.
        assert_eq!(decoded(&values("ZZZG00")), None);
        assert_eq!(decoded(&values("ZZZG0")), Some(vec![0xFF, 0xFF, 0x00]));
        // One symbol carries no byte at all.
        assert_eq!(decoded(&values("0")), None);
    }

    #[test]
    fn a_symbol_outside_the_alphabet_has_no_value() {
        for refused in ['I', 'L', 'O', 'U', 'i', 'l', 'o', 'u', '-', ' ', '\u{ff21}'] {
            assert_eq!(symbol_value(refused), None, "{refused:?}");
        }
    }

    /// The 33-byte device keys of ADR 0001 section 2.4 vectors 1 to 3 and the
    /// first 10 bytes of the SHA-256 the fingerprint of each is made of: the
    /// literals of `crates/crypto/src/device_fingerprint/tests.rs`
    /// (`KNOWN_ANSWERS`), computed outside the crate.
    const FINGERPRINT_VECTORS: [([u8; 33], [u8; 10]); 3] = [
        (
            [
                0x05, 0x1d, 0x68, 0x5f, 0xce, 0xea, 0x58, 0xd3, 0xca, 0x53, 0xd9, 0x4d, 0x3f, 0xb8,
                0x9e, 0x45, 0xf4, 0x97, 0x03, 0x12, 0x3e, 0x21, 0x25, 0x1e, 0x7a, 0x04, 0x9c, 0x61,
                0xf2, 0xd9, 0x54, 0x76, 0x62,
            ],
            [0x44, 0xe5, 0xc7, 0xec, 0xb8, 0xf8, 0xb2, 0x37, 0x76, 0x41],
        ),
        (
            [
                0x05, 0xf8, 0x93, 0xc8, 0x50, 0x03, 0x96, 0x83, 0x18, 0x7d, 0xcd, 0x3b, 0x07, 0x69,
                0x3a, 0xb5, 0x8a, 0x15, 0x7a, 0x53, 0x78, 0x57, 0xba, 0xca, 0xb5, 0xfc, 0x38, 0xb2,
                0xbe, 0xb4, 0xeb, 0x1f, 0x6d,
            ],
            [0xbd, 0xd4, 0xb0, 0x99, 0x6d, 0x7b, 0x49, 0xff, 0x62, 0xab],
        ),
        (
            [
                0x05, 0x21, 0xaa, 0x8e, 0x78, 0xfd, 0x25, 0xcb, 0xbd, 0x80, 0x5c, 0x08, 0x7e, 0x1e,
                0xd2, 0xdd, 0x5f, 0x80, 0x11, 0xdf, 0x4e, 0xd2, 0x63, 0xcc, 0xa0, 0xff, 0xbd, 0x9a,
                0x60, 0x13, 0x39, 0xaa, 0x0a,
            ],
            [0x01, 0xcb, 0x77, 0x03, 0x3f, 0xfa, 0x9b, 0xd1, 0x4d, 0xe8],
        ),
    ];

    /// `bytes` encoded by this module, in groups of four symbols joined by `-`:
    /// the shape of a device fingerprint text.
    fn grouped(bytes: &[u8]) -> String {
        let symbols = encode(bytes);
        symbols
            .as_bytes()
            .chunks(4)
            .map(|group| String::from_utf8_lossy(group).into_owned())
            .collect::<Vec<_>>()
            .join("-")
    }

    #[test]
    fn the_linking_code_encoder_renders_the_device_fingerprint_text_identically() {
        use pigeon_crypto::{
            device_auth::DeviceAuthPublicKey, device_fingerprint::DeviceFingerprint,
        };

        for (key, hash_prefix) in FINGERPRINT_VECTORS {
            let key = DeviceAuthPublicKey::from_serialized(&key).expect("canonical device key");
            assert_eq!(
                DeviceFingerprint::of(&key).to_string(),
                grouped(&hash_prefix)
            );
        }
    }

    #[test]
    fn every_symbol_renders_as_in_the_fingerprint_vectors() {
        // The bytes and texts of `first_half` and `second_half` in
        // `crates/crypto/src/device_fingerprint/tests.rs`: between them the 32
        // symbols in value order.
        let first_half = [0x00, 0x44, 0x32, 0x14, 0xc7, 0x42, 0x54, 0xb6, 0x35, 0xcf];
        let second_half = [0x84, 0x65, 0x3a, 0x56, 0xd7, 0xc6, 0x75, 0xbe, 0x77, 0xdf];
        assert_eq!(grouped(&first_half), "0123-4567-89AB-CDEF");
        assert_eq!(grouped(&second_half), "GHJK-MNPQ-RSTV-WXYZ");
    }

    #[test]
    fn either_case_has_the_same_value() {
        for (index, &symbol) in ALPHABET.iter().enumerate() {
            let upper = char::from(symbol);
            let lower = upper.to_ascii_lowercase();
            assert_eq!(symbol_value(upper), u8::try_from(index).ok());
            assert_eq!(symbol_value(lower), u8::try_from(index).ok());
        }
    }

    #[test]
    fn the_encoder_hands_back_a_wiping_buffer() {
        // The annotation is the proof: a plain `String` return does not compile.
        let text: Zeroizing<String> = encode(&[0xDE, 0xAD, 0xBE, 0xEF, 0x42]);
        assert_eq!(text.len(), 8);
    }

    #[test]
    fn the_encoder_buffer_is_never_regrown() {
        for length in 0..400_usize {
            let bytes = vec![0xA5_u8; length];
            let text = encode(&bytes);
            assert_eq!(text.capacity(), text.len(), "length {length}");
        }
    }

    #[test]
    fn the_decoder_hands_back_a_wiping_buffer() {
        // The annotation is the proof: a plain `Vec` return does not compile.
        let bytes: Option<Zeroizing<Vec<u8>>> = decode(&values("ZZZG"));
        assert_eq!(bytes.map(|bytes| bytes.to_vec()), Some(vec![0xFF, 0xFF]));
    }

    #[test]
    fn the_decoder_buffer_is_never_regrown() {
        for length in 0..400_usize {
            let text = encode(&vec![0x5A_u8; length]);
            let bytes = decode(&values(&text)).unwrap();
            assert_eq!(bytes.len(), length);
            assert_eq!(bytes.capacity(), bytes.len(), "length {length}");
        }
    }
}
