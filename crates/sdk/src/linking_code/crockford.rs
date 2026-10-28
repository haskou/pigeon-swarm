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

/// Encodes `bytes` as upper-case symbols.
pub(super) fn encode(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(symbol_count_for(bytes.len()));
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
pub(super) fn decode(symbols: &[u8]) -> Option<Vec<u8>> {
    let byte_count = symbols.len() * BITS_PER_SYMBOL / BITS_PER_BYTE;
    if symbols.len() != symbol_count_for(byte_count) {
        return None;
    }
    let mut bytes = Vec::with_capacity(byte_count);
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

    #[test]
    fn five_bytes_make_eight_symbols_and_come_back_unchanged() {
        let bytes = [0xDE, 0xAD, 0xBE, 0xEF, 0x42];
        let text = encode(&bytes);
        assert_eq!(text.len(), 8);
        assert_eq!(decode(&values(&text)), Some(bytes.to_vec()));
    }

    #[test]
    fn every_length_to_a_few_hundred_bytes_round_trips() {
        for length in 0..400_usize {
            let bytes: Vec<u8> = (0..length)
                .map(|i| u8::try_from(i * 7 % 256).unwrap())
                .collect();
            let text = encode(&bytes);
            assert_eq!(text.len(), symbol_count_for(length));
            assert_eq!(decode(&values(&text)), Some(bytes), "length {length}");
        }
    }

    #[test]
    fn a_known_value_has_the_text_of_the_alphabet() {
        // 0xFF 0xFF: 11111 11111 11111 1(0000) -> Z Z Z G (10000 = 16).
        assert_eq!(encode(&[0xFF, 0xFF]), "ZZZG");
        assert_eq!(encode(&[0x00]), "00");
        assert_eq!(encode(&[]), "");
    }

    #[test]
    fn a_padding_bit_that_is_not_zero_is_refused() {
        // "ZZZG" is 0xFFFF; "ZZZH" (10001) sets a padding bit in the last symbol.
        assert_eq!(decode(&values("ZZZG")), Some(vec![0xFF, 0xFF]));
        assert_eq!(decode(&values("ZZZH")), None);
    }

    #[test]
    fn a_whole_symbol_of_padding_is_refused() {
        // Two bytes need four symbols; six decode to three bytes, which need
        // only five, so the sixth is a whole symbol of padding.
        assert_eq!(decode(&values("ZZZG00")), None);
        assert_eq!(decode(&values("ZZZG0")), Some(vec![0xFF, 0xFF, 0x00]));
        // One symbol carries no byte at all.
        assert_eq!(decode(&values("0")), None);
    }

    #[test]
    fn a_symbol_outside_the_alphabet_has_no_value() {
        for refused in ['I', 'L', 'O', 'U', 'i', 'l', 'o', 'u', '-', ' ', '\u{ff21}'] {
            assert_eq!(symbol_value(refused), None, "{refused:?}");
        }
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
}
