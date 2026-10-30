// SPDX-License-Identifier: AGPL-3.0-only
//! The normal handler of a blob of the own mailbox, behind a seam.
//!
//! [`Receiver::poll`](super::Receiver::poll) gives every blob to the linking
//! state first (rule A1 of ADR 0025 section 2.8.4) and only then to this
//! handler. The seam exists so that a test can see whether the handler was
//! reached at all: the blob that matters, a first message from the temporary
//! identity, can only be sealed with that identity's private key, which no
//! caller of the SDK holds, so the order cannot be proven with a message the
//! real `Inbox` would open. The profile's `open_or_link` has the same seam,
//! `ProfileNormalHandler`, with the profile inbox's error type (PS-735).

use pigeon_core::{account::Account, error::CoreError, inbox::Inbox};
use zeroize::Zeroizing;

/// Opens one blob of the own mailbox as a message.
pub(crate) trait NormalHandler: Send {
    /// The plaintext of `blob` for `account`, with the padding removed.
    ///
    /// # Errors
    /// [`CoreError`] for a blob that does not open (garbled, replayed, from an
    /// unknown sender).
    fn open(&mut self, account: &Account, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError>;
}

impl NormalHandler for Inbox {
    fn open(&mut self, account: &Account, blob: &[u8]) -> Result<Zeroizing<Vec<u8>>, CoreError> {
        Self::open(self, account, blob).map(|opened| opened.plaintext)
    }
}
