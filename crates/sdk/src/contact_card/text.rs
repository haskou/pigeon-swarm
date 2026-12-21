// SPDX-License-Identifier: AGPL-3.0-only
//! The text form of a contact card, for a paste or a QR code: `PIGEON://CARD/`
//! and the upper-case Crockford base32 of the card bytes, no separators (ADR
//! 0021 section 2.12.1). One card has one text, and the reader accepts that text
//! only.
//!
//! The reader's order, so nothing is done on a hostile input before its cheap
//! limits: the raw length, one trailing LF or CRLF, the prefix byte for byte,
//! the symbols (upper case only), the symbol count and padding bits, then the
//! card checks of [`ContactCard::decode`]. A refusal is a fixed text that holds
//! nothing of the input.

use pigeon_proto::crockford;

use super::{ContactCard, ContactCardError, MAX_CARD_BYTES};

/// The prefix of the text form; the card version is byte 0 of the payload, not
/// part of the prefix.
pub const CARD_TEXT_PREFIX: &str = "PIGEON://CARD/";

/// The longest canonical text: the prefix and the symbols of the largest card.
pub const MAX_CARD_TEXT_BYTES: usize =
    CARD_TEXT_PREFIX.len() + crockford::symbol_count_for(MAX_CARD_BYTES);

/// The bytes of the longest line end the reader drops (CRLF).
const LINE_END_BYTES: usize = 2;

/// The longest input the reader looks at: a canonical text and a CRLF.
pub const MAX_CARD_TEXT_INPUT_BYTES: usize = MAX_CARD_TEXT_BYTES + LINE_END_BYTES;

impl ContactCard {
    /// The canonical text of the card: the prefix and the card bytes in
    /// upper-case Crockford base32. `from_text` reads it back to an equal card.
    #[must_use]
    pub fn to_text(&self) -> String {
        let symbols = crockford::encode(&self.encode());
        let mut text = String::with_capacity(CARD_TEXT_PREFIX.len() + symbols.len());
        text.push_str(CARD_TEXT_PREFIX);
        text.push_str(&symbols);
        text
    }

    /// Reads a card from pasted or scanned text, in the order of the module
    /// documentation. Only the canonical text is accepted, with at most one
    /// LF or CRLF after it.
    ///
    /// # Errors
    /// [`ContactCardError::TooLarge`] for an input over
    /// [`MAX_CARD_TEXT_INPUT_BYTES`], which is decided before anything else is
    /// read; [`ContactCardError::WrongPrefix`], [`ContactCardError::InvalidSymbol`]
    /// or [`ContactCardError::InvalidEncoding`] for text that is not the
    /// canonical text of some byte string; then the errors of
    /// [`ContactCard::decode`]. No error holds a byte of the input.
    pub fn from_text(text: &str) -> Result<Self, ContactCardError> {
        if text.len() > MAX_CARD_TEXT_INPUT_BYTES {
            return Err(ContactCardError::TooLarge);
        }
        let body = without_line_end(text)
            .strip_prefix(CARD_TEXT_PREFIX)
            .ok_or(ContactCardError::WrongPrefix)?;
        let symbols = symbol_values(body)?;
        let bytes = crockford::decode(&symbols).ok_or(ContactCardError::InvalidEncoding)?;
        Self::decode(&bytes)
    }
}

/// `text` without one trailing LF or CRLF, and nothing else.
fn without_line_end(text: &str) -> &str {
    text.strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text)
}

/// The value of each symbol of `body`. Crockford folds case, so the letters
/// are checked here: a lower-case letter is a second spelling and is refused.
fn symbol_values(body: &str) -> Result<Vec<u8>, ContactCardError> {
    body.bytes()
        .map(|byte| {
            if byte.is_ascii_lowercase() {
                return None;
            }
            crockford::symbol_value(char::from(byte))
        })
        .collect::<Option<Vec<u8>>>()
        .ok_or(ContactCardError::InvalidSymbol)
}
