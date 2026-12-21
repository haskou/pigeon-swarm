// SPDX-License-Identifier: AGPL-3.0-only
//! Crockford base32, the one symbol codec of the crates that write bytes as
//! text (ADR 0025 section 9.3): the bytes read as one big-endian bit string,
//! five bits per symbol, the alphabet `0123456789ABCDEFGHJKMNPQRSTVWXYZ`, the
//! last symbol padded with zero bits, no check symbol.
//!
//! The linking code, the device fingerprint, the public invitation and the
//! contact card text use it; each of them owns its own prefix, separators and
//! whitespace rule, and only the symbols are shared here.
//!
//! This is an encoding, not a primitive (ADR 0025 section 10 step 3 uses
//! the same alphabet for account numbers). It is strict where a text must have
//! one reading per payload: a whole symbol of padding is refused, and so is any
//! padding bit that is not zero. Letters fold only by case; `I`, `L`, `O` and
//! `U` are outside the alphabet and are refused, never read as another symbol.
//!
//! The linking code carries a secret nonce, so every buffer this module hands
//! back is a [`Zeroizing`] one, allocated once at its final size: `Zeroizing`
//! wipes only the allocation it holds, and a buffer that grew would leave the
//! abandoned copies behind.

use zeroize::Zeroizing;

/// The 32 symbols, in value order (Crockford's alphabet: no `I`, `L`, `O`, `U`).
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Bits carried by one symbol.
const BITS_PER_SYMBOL: usize = 5;

/// Bits in one byte.
const BITS_PER_BYTE: usize = 8;

/// The value (0 to 31) of `character` in either case, or `None` outside the
/// alphabet.
#[must_use]
pub fn symbol_value(character: char) -> Option<u8> {
    let upper = u8::try_from(character.to_ascii_uppercase()).ok()?;
    let position = ALPHABET.iter().position(|&symbol| symbol == upper)?;
    u8::try_from(position).ok()
}

/// The upper-case symbol of the low five bits of `value`.
#[must_use]
pub fn symbol_char(value: u8) -> char {
    symbol_at(u16::from(value))
}

/// Encodes `bytes` as upper-case symbols, in a buffer that is wiped on drop and
/// whose capacity is its final length.
#[must_use]
pub fn encode(bytes: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(symbol_count_for(bytes.len())));
    let mut buffer: u16 = 0;
    let mut buffered_bits = 0_usize;
    for &byte in bytes {
        // The bits left in the buffer are shifted clear of the byte, so the two are added.
        buffer = (buffer << BITS_PER_BYTE) + u16::from(byte);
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
#[must_use]
pub const fn symbol_count_for(byte_count: usize) -> usize {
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
#[must_use]
pub fn decode(symbols: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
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
        // The bits left in the buffer are shifted clear of the symbol, so the two are added.
        buffer = (buffer << BITS_PER_SYMBOL) + u16::from(symbol);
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
mod tests;
