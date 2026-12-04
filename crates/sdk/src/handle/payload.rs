// SPDX-License-Identifier: AGPL-3.0-only
//! The two payload types that only the handle owns: the plaintext of an outgoing message and the
//! public view of the linking in progress.

use pigeon_core::padding::MAX_RATCHET_PAYLOAD_BYTES;
use zeroize::Zeroizing;

use crate::{linking::PendingLinking, linking_code::CheckCode};

/// The plaintext of one outgoing message, wiped on drop. It has no `Debug`, `Display`, `Clone` or
/// `Serialize`, so it is neither logged nor copied by accident (ADR 0028 section 2.9). It is at
/// most [`MAX_RATCHET_PAYLOAD_BYTES`] long, the largest message the protocol carries, so the queue
/// of a handle holds a bounded amount of plaintext.
pub struct OutgoingText(Zeroizing<Vec<u8>>);

/// Why an [`OutgoingText`] was refused. It carries no byte of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum OutgoingTextError {
    /// The text is longer than the largest message ([`MAX_RATCHET_PAYLOAD_BYTES`] bytes).
    #[error("the text is longer than the largest message")]
    TooLong,
}

impl OutgoingText {
    /// The plaintext `text`; the handle takes the buffer and wipes it once the send is done. A
    /// text that is refused is wiped here.
    ///
    /// # Errors
    /// [`OutgoingTextError::TooLong`] above [`MAX_RATCHET_PAYLOAD_BYTES`].
    pub fn new(text: Vec<u8>) -> Result<Self, OutgoingTextError> {
        let text = Zeroizing::new(text);
        if text.len() > MAX_RATCHET_PAYLOAD_BYTES {
            return Err(OutgoingTextError::TooLong);
        }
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
