// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox of a profile with the linking handler in front (rule A1 of ADR
//! 0025 section 2.8.4; card PS-697).
//!
//! The device that links another device reads its own mailbox through a
//! [`ProfileInbox`]. [`ProfileInbox::open_or_link`] asks the
//! [`ExistingDevice`] first: a blob that names the pending temporary identity
//! is the linking handler's, and whatever the handler does with it, it is never
//! given to the normal handler (`ProfileInbox::open`, which is crate-private;
//! review SL-PS024, I2 and I4).

use pigeon_core::account::Account;
use zeroize::Zeroizing;

use super::{ProfileInbox, ReceiveError};
use crate::linking::{ExistingDevice, LinkingError, ReplyEvent};

/// What one blob of the own mailbox came to.
pub enum InboxOutcome {
    /// An ordinary message: its plaintext, opened by the profile's inbox.
    Message(Zeroizing<Vec<u8>>),
    /// The blob was the linking handler's; this is what it did.
    Linking(ReplyEvent),
}

/// Why a blob of the own mailbox could not be taken. No variant carries a key,
/// a plaintext or a blob.
#[derive(Debug, thiserror::Error)]
pub enum InboxError {
    /// The linking handler took the blob and the reply broke the strict reader
    /// (A3): the linking is over.
    #[error(transparent)]
    Linking(#[from] LinkingError),
    /// The blob was not the linking handler's and the profile's inbox refused
    /// it.
    #[error(transparent)]
    Receive(#[from] ReceiveError),
}

impl ProfileInbox<'_> {
    /// Opens one blob of the own mailbox, the linking handler first (A1).
    ///
    /// # Errors
    /// [`InboxError::Linking`] for a reply that decrypted and then failed the
    /// strict reader; [`InboxError::Receive`] with the errors of
    /// `ProfileInbox::open` (crate-private) for any other blob.
    pub fn open_or_link(
        &mut self,
        linking: &mut ExistingDevice,
        account: &Account,
        blob: &[u8],
    ) -> Result<InboxOutcome, InboxError> {
        if let Some(event) = linking.route_inbox_blob(blob)? {
            return Ok(InboxOutcome::Linking(event));
        }
        Ok(InboxOutcome::Message(self.open(account, blob)?))
    }
}
