// SPDX-License-Identifier: AGPL-3.0-only
//! The plaintext of an outgoing message, which a front end checks here before it asks for a send,
//! and the public view of the linking in progress.

use pigeon_proto::payload_envelope::{MAX_TEXT_BYTES, TextError, text_body_length};
use zeroize::Zeroizing;

use crate::{linking::PendingLinking, linking_code::CheckCode};

/// The plaintext of one outgoing message, wiped on drop. It has no `Debug`, `Display`, `Clone` or
/// `Serialize`, so it is neither logged nor copied by accident (ADR 0028 section 2.9). It is
/// strict UTF-8 of 1 to [`OutgoingText::MAX_BYTES`] bytes, a limit that every kind of send can carry, so the
/// queue of a handle holds a bounded amount of plaintext and every queued text can be sent.
pub struct OutgoingText(Zeroizing<Vec<u8>>);

/// Why an [`OutgoingText`] was refused. It carries no byte of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OutgoingTextError {
    /// The text is longer than [`OutgoingText::MAX_BYTES`].
    #[error("the text is longer than the limit")]
    TooLong,
    /// The text has no byte.
    #[error("the text is empty")]
    Empty,
    /// The bytes are not strict UTF-8.
    #[error("the text is not valid UTF-8")]
    NotUtf8,
}

impl From<TextError> for OutgoingTextError {
    fn from(error: TextError) -> Self {
        match error {
            TextError::TooLarge => Self::TooLong,
            TextError::Empty => Self::Empty,
            TextError::NotUtf8 => Self::NotUtf8,
        }
    }
}

impl OutgoingText {
    /// The most bytes a text has: the one limit of the protocol, for the sender and the reader.
    pub const MAX_BYTES: usize = MAX_TEXT_BYTES;

    /// The plaintext `text`; the handle takes the buffer and wipes it once the send is done. A
    /// text that is refused is wiped here.
    ///
    /// # Errors
    /// [`OutgoingTextError::TooLong`] above [`Self::MAX_BYTES`] (checked before the bytes are
    /// scanned); [`OutgoingTextError::Empty`]; [`OutgoingTextError::NotUtf8`].
    pub fn new(text: Vec<u8>) -> Result<Self, OutgoingTextError> {
        let text = Zeroizing::new(text);
        text_body_length(&text)?;
        Ok(Self(text))
    }

    /// The bytes to seal.
    pub(super) fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The linking in progress on this device, as a front end shows it. Public data: no key, no
/// session and no code text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkingStatus {
    account_number: CheckCode,
    account_number_confirmed: bool,
    holds_reply: bool,
}

impl LinkingStatus {
    /// The status of `pending`.
    pub(super) fn of(pending: &PendingLinking) -> Self {
        Self {
            account_number: pending.account_number(),
            account_number_confirmed: pending.account_number_confirmed(),
            holds_reply: pending.holds_reply(),
        }
    }

    /// The account number the user compares with the new device (spec section 3.2, step 3).
    #[must_use]
    pub const fn account_number(&self) -> &CheckCode {
        &self.account_number
    }

    /// Whether the user confirmed on this device that the account numbers match.
    #[must_use]
    pub const fn account_number_confirmed(&self) -> bool {
        self.account_number_confirmed
    }

    /// Whether the reply of the new device is held, waiting for that confirmation.
    #[must_use]
    pub const fn holds_reply(&self) -> bool {
        self.holds_reply
    }
}

#[cfg(test)]
mod tests;
