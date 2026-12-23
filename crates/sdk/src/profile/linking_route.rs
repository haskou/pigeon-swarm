// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox of a profile with the linking handler in front (rule A1 of ADR
//! 0025 section 2.8.4): a blob that names the pending temporary identity is the
//! linking handler's and never reaches the normal handler
//! (`ProfileInbox::open`). The profile has one linking state; the caller passes
//! none.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use super::Received;
use super::{Profile, ProfileInbox, ReceiveError};
use crate::{
    device_account::DeviceAccount,
    identifiers::AccountId,
    linking::{InboxOutcome, LinkingError, MessageSender, OwnLinking},
};
use pigeon_core::account::Account;

/// Opens one blob of the own mailbox as a message: the normal handler behind
/// [`ProfileInbox::open_or_link`], the seam of the receiver's `NormalHandler`.
/// A test counts with it the blobs that reach the handler, which the real inbox
/// cannot show.
pub(crate) trait ProfileNormalHandler {
    /// What `blob` came to for `account`: its text, with its sender only when
    /// this open confirmed it, or a control message. Errors: [`ReceiveError`]
    /// for a blob that does not open.
    fn open(&mut self, account: &Account, blob: &[u8]) -> Result<Received, ReceiveError>;
}

impl<F> ProfileNormalHandler for F
where
    F: FnMut(&Account, &[u8]) -> Result<Received, ReceiveError>,
{
    fn open(&mut self, account: &Account, blob: &[u8]) -> Result<Received, ReceiveError> {
        self(account, blob)
    }
}

/// Why a blob of the own mailbox could not be taken. No variant carries a key,
/// a plaintext or a blob.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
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
    /// Opens one blob of the own mailbox, the linking handler first (A1), on
    /// the linking state. Waits while another task holds its guard; do not hold
    /// [`OwnLinking::lock`] across this call.
    ///
    /// # Errors
    /// `InboxError::Linking` for a reply that failed the strict reader,
    /// `Receive`.
    pub async fn open_or_link(
        &mut self,
        account: &DeviceAccount,
        blob: &[u8],
    ) -> Result<InboxOutcome, InboxError> {
        let profile: &Profile = self.profile();
        Self::open_or_link_with(
            profile.linking(),
            &mut |account: &Account, blob: &[u8]| self.open(account, blob),
            account.account(),
            blob,
        )
        .await
    }

    /// Rule A1 alone: asks `linking` whether it takes `blob`. `Some` is the
    /// linking handler's outcome, which no normal handler may see; `None` is a
    /// blob it left alone, not opened, parsed or changed. Errors:
    /// `InboxError::Linking`.
    pub(crate) async fn route_to_linking(
        linking: &OwnLinking,
        blob: &[u8],
    ) -> Result<Option<InboxOutcome>, InboxError> {
        let routed = linking.lock().await.route_inbox_blob(blob)?;
        Ok(routed.map(InboxOutcome::Linking))
    }

    /// Rule A1 over a normal handler given by the caller: asks `linking` first,
    /// and gives the blob to `handler` only when the linking state did not take
    /// it. The seam lets a test count the blobs that reach the handler. Errors:
    /// `InboxError::Linking`, `InboxError::Receive` with the error of
    /// `handler`.
    pub(crate) async fn open_or_link_with(
        linking: &OwnLinking,
        handler: &mut impl ProfileNormalHandler,
        account: &Account,
        blob: &[u8],
    ) -> Result<InboxOutcome, InboxError> {
        if let Some(outcome) = Self::route_to_linking(linking, blob).await? {
            return Ok(outcome);
        }
        Ok(match handler.open(account, blob)? {
            Received::Message(text, confirmed, history) => {
                InboxOutcome::Message(text, MessageSender::confirmed(confirmed, history))
            }
            Received::Unconfirmed(text) => InboxOutcome::UnconfirmedMessage(text),
            Received::Request(account) => InboxOutcome::MessageRequest {
                account: AccountId::from_crypto(account),
            },
            Received::Control => InboxOutcome::Control,
        })
    }
}
