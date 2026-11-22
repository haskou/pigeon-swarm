// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox of a profile with the linking handler in front (rule A1 of ADR
//! 0025 section 2.8.4; card PS-697).
//!
//! The device that links another device reads its own mailbox through a
//! [`ProfileInbox`]. [`ProfileInbox::open_or_link`] asks the linking state of
//! the profile first ([`Profile::linking`]): a blob that names the pending
//! temporary identity is the linking handler's, and whatever the handler does
//! with it, it is never given to the normal handler (`ProfileInbox::open`,
//! which is crate-private; review SL-PS024, I2 and I4). The caller passes no
//! linking state: the profile has exactly one (card PS-730).
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

use super::{Profile, ProfileInbox, ReceiveError};
use crate::profile::devices::grants::receive::Received;
use crate::{
    device_account::DeviceAccount,
    linking::{InboxOutcome, LinkingError, MessageSender, OwnLinking},
};
use pigeon_core::account::Account;

/// Opens one blob of the own mailbox as a message: the normal handler behind
/// [`ProfileInbox::open_or_link`].
///
/// The same seam as `NormalHandler` of the messenger's receiver, with the
/// profile inbox's error type. It exists so that a test can count how many
/// blobs reach the handler: the blob that matters, a first message from the
/// temporary identity, can only be sealed with that identity's private key,
/// which only the new device holds, so the real profile inbox cannot show that
/// it was reached (PS-735). Any `FnMut` of this shape is a handler, so a test
/// double is a closure that counts; the production handler is
/// `ProfileInbox::open`.
pub(crate) trait ProfileNormalHandler {
    /// What `blob` came to for `account`: its text, with its sender only when
    /// this open confirmed it, or a control message.
    ///
    /// # Errors
    /// [`ReceiveError`] for a blob that does not open.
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
    /// the linking state of the profile ([`Profile::linking`]).
    ///
    /// Waits while another task holds the guard of that state (an `offer`, a
    /// `send` or an `apply_reply` in progress); do not hold the guard of
    /// [`OwnLinking::lock`] across this call.
    ///
    /// # Errors
    /// [`InboxError::Linking`] for a reply that decrypted and then failed the
    /// strict reader; [`InboxError::Receive`] with the errors of
    /// `ProfileInbox::open` (crate-private) for any other blob.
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

    /// Rule A1 alone: asks `linking` whether it takes `blob`, and does nothing
    /// else. `Some` is the linking handler's outcome, which no normal handler
    /// may see; `None` is a blob the linking state left alone, which this call
    /// has not opened, parsed or changed any state for. The one place that asks
    /// the linking state first: [`ProfileInbox::open_or_link_with`] continues
    /// with its handler on `None`, the linking-only read of the receiver stops.
    ///
    /// # Errors
    /// [`InboxError::Linking`] for a reply that decrypted and then failed the
    /// strict reader.
    pub(crate) async fn route_to_linking(
        linking: &OwnLinking,
        blob: &[u8],
    ) -> Result<Option<InboxOutcome>, InboxError> {
        let routed = linking.lock().await.route_inbox_blob(blob)?;
        Ok(routed.map(InboxOutcome::Linking))
    }

    /// Rule A1 over a normal handler given by the caller: asks `linking`
    /// first, and gives the blob to `handler` only when the linking state did
    /// not take it. [`ProfileInbox::open_or_link`] is this with
    /// `ProfileInbox::open` as the handler; the seam lets a test count the
    /// blobs that reach the handler (PS-735).
    ///
    /// # Errors
    /// [`InboxError::Linking`] for a reply that decrypted and then failed the
    /// strict reader; [`InboxError::Receive`] with the error of `handler`.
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
            Received::Message(text, confirmed) => {
                InboxOutcome::Message(text, MessageSender::confirmed(confirmed))
            }
            Received::Unconfirmed(text) => InboxOutcome::UnconfirmedMessage(text),
            Received::Control => InboxOutcome::Control,
        })
    }
}
