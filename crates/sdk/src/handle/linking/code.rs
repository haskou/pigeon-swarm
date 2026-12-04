// SPDX-License-Identifier: AGPL-3.0-only
//! The text inputs of the linking commands, bounded when they are made, so the queue of a handle
//! holds a bounded amount of them and a refused text is wiped at once.

use zeroize::Zeroizing;

use crate::linking_code::MAX_CODE_INPUT_BYTES;

/// The text of a linking code a user pasted or scanned, wiped on drop. It carries the linking
/// nonce, so it has no `Debug`, `Display`, `Clone` or `Serialize`: it is neither logged nor copied
/// by accident (ADR 0028 section 2.9). It is at most [`MAX_CODE_INPUT_BYTES`] long, checked here,
/// before it is queued and before any node is dialled (spec section 3.8.3, rule 1).
pub struct LinkingCodeText(Zeroizing<String>);

/// Why a [`LinkingCodeText`] was refused. It carries no byte of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LinkingCodeTextError {
    /// The text is longer than [`MAX_CODE_INPUT_BYTES`].
    #[error("the text is longer than any linking code")]
    TooLong,
}

impl LinkingCodeText {
    /// The code `text`; the handle takes the buffer and wipes it once the offer was read. A text
    /// that is refused is wiped here.
    ///
    /// # Errors
    /// [`LinkingCodeTextError::TooLong`] above [`MAX_CODE_INPUT_BYTES`].
    pub fn new(text: String) -> Result<Self, LinkingCodeTextError> {
        let text = Zeroizing::new(text);
        if text.len() > MAX_CODE_INPUT_BYTES {
            return Err(LinkingCodeTextError::TooLong);
        }
        Ok(Self(text))
    }

    /// The text the offer parses.
    pub(in crate::handle) fn as_str(&self) -> &str {
        &self.0
    }
}

/// The check code a user typed, to compare with the one of an offer. Public data (the new device
/// shows it), bounded like a code line so the queue stays bounded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckCodeText(String);

/// Why a [`CheckCodeText`] was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CheckCodeTextError {
    /// The text is longer than [`MAX_CODE_INPUT_BYTES`].
    #[error("the text is longer than any check code")]
    TooLong,
}

impl CheckCodeText {
    /// The check code `text`.
    ///
    /// # Errors
    /// [`CheckCodeTextError::TooLong`] above [`MAX_CODE_INPUT_BYTES`].
    pub fn new(text: String) -> Result<Self, CheckCodeTextError> {
        if text.len() > MAX_CODE_INPUT_BYTES {
            return Err(CheckCodeTextError::TooLong);
        }
        Ok(Self(text))
    }

    pub(in crate::handle) fn as_str(&self) -> &str {
        &self.0
    }
}
