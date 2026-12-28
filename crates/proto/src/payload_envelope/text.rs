// SPDX-License-Identifier: AGPL-3.0-only
//! The rule of the text body, kind `0x01` of the payload envelope (ADR 0012
//! section 10.2 row V21): [`TEXT_BODY_VERSION`], then the UTF-8 text, 1 to
//! [`MAX_TEXT_BYTES`] bytes. One rule for every path: the reader of both
//! carriers ([`read_text_body`]) and every sender ([`text_body_length`]) call
//! it. Checks run in a fixed order: size, version, empty, one UTF-8 scan; no
//! allocation by an input length. The bytes are the user's: no normalization,
//! no byte-order-mark strip, no trim, so one text has one body. Nothing is
//! signed or hashed here; the session authenticates the envelope.

use super::{MAX_TEXT_BODY_BYTES, PayloadEnvelopeError};

/// The version byte at the start of a text body. A later body layout (a
/// reply reference) is a new text version; the message id is its own entry,
/// kind `0x0E`.
pub const TEXT_BODY_VERSION: u8 = 0x01;

/// Bytes of the text version at the start of a text body.
pub(super) const TEXT_VERSION_BYTES: usize = 1;

/// The most bytes of the text of a message, for the sender and for the reader (ADR 0012 row V21,
/// ADR 0021 section 2.5.3). One number for every kind of send, so a text that the app takes can
/// always be sent; `pigeon-core` and `pigeon-store` hold it to the rooms they know at compile time.
pub const MAX_TEXT_BYTES: usize = 60_000;

/// Why a text is not one valid text. Carries no byte of the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TextError {
    /// More than [`MAX_TEXT_BYTES`] bytes.
    #[error("the text is longer than the limit")]
    TooLarge,
    /// No byte at all.
    #[error("the text is empty")]
    Empty,
    /// The bytes are not strict UTF-8.
    #[error("the text is not valid UTF-8")]
    NotUtf8,
}

impl From<TextError> for PayloadEnvelopeError {
    fn from(error: TextError) -> Self {
        match error {
            TextError::TooLarge => Self::TextTooLarge,
            TextError::Empty => Self::EmptyText,
            TextError::NotUtf8 => Self::NotUtf8,
        }
    }
}

/// Checks `text` as the user text of a message and returns the length of the
/// text body that carries it: the version byte and the text.
///
/// # Errors
/// [`TextError::TooLarge`] above [`MAX_TEXT_BYTES`] (checked before the
/// bytes are scanned); [`TextError::Empty`]; [`TextError::NotUtf8`].
pub fn text_body_length(text: &[u8]) -> Result<usize, TextError> {
    checked_text(text).map(|text| TEXT_VERSION_BYTES + text.len())
}

/// The one implementation of the text rule: size, empty, then one UTF-8 scan.
fn checked_text(text: &[u8]) -> Result<&str, TextError> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(TextError::TooLarge);
    }
    if text.is_empty() {
        return Err(TextError::Empty);
    }
    std::str::from_utf8(text).map_err(|_| TextError::NotUtf8)
}

/// The text of a text `body`, as one canonical text body.
///
/// # Errors
/// [`PayloadEnvelopeError::TextTooLarge`] above [`MAX_TEXT_BODY_BYTES`];
/// [`PayloadEnvelopeError::UnknownTextVersion`] (before the text is read);
/// [`PayloadEnvelopeError::EmptyText`] for a version byte alone or no byte;
/// [`PayloadEnvelopeError::NotUtf8`].
pub fn read_text_body(body: &[u8]) -> Result<&str, PayloadEnvelopeError> {
    if body.len() > MAX_TEXT_BODY_BYTES {
        return Err(PayloadEnvelopeError::TextTooLarge);
    }
    let Some((&version, text)) = body.split_first() else {
        return Err(PayloadEnvelopeError::EmptyText);
    };
    if version != TEXT_BODY_VERSION {
        return Err(PayloadEnvelopeError::UnknownTextVersion);
    }
    Ok(checked_text(text)?)
}

#[cfg(test)]
mod tests;
