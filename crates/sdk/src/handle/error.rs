// SPDX-License-Identifier: AGPL-3.0-only
//! The errors of the owned handle: what its own machinery refuses, and the [`SdkError`] of the
//! operation it ran.

use pigeon_core::full_handle::FullHandleError;
use pigeon_crypto::handle::name::HandleNameError;

use crate::{
    error::{DeleteRequestError, SdkError, TrustError},
    linking::{LinkingError, SendError, StepFourError},
    profile::{
        ProfileError,
        username::{UsernameConfigError, UsernameError},
    },
};

/// Why a call on the handle failed. No variant carries a key, a seed or a plaintext.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HandleError {
    /// The operation ran in the owner thread and failed there, as it fails on a
    /// [`Messenger`](crate::Messenger): the same error, unchanged.
    #[error(transparent)]
    Sdk(#[from] SdkError),
    /// The trust command was refused, as the call of the [`Profile`](crate::Profile) refuses it:
    /// the same error, unchanged. It carries no digit.
    #[error(transparent)]
    Trust(#[from] TrustError),
    /// The owner thread has ended or is ending: nothing was run, or the answer was never given.
    #[error("the owner thread of the handle is closed")]
    Closed,
    /// The command queue is full: nothing was queued and the payload was dropped.
    #[error("the command queue of the handle is full")]
    Busy,
    /// The owner thread or its runtime could not be started; nothing was opened.
    #[error("the owner thread of the handle could not be started")]
    Spawn(#[source] std::io::Error),
    /// The profile could not be opened in the owner thread; the thread ended.
    #[error("the profile could not be opened")]
    OpenFailed(#[source] ProfileError),
    /// No live receiver has this id: it was closed, or it belongs to another handle.
    #[error("no live receiver has this id")]
    UnknownReceiver,
    /// The network already has a live receiver: a device reads one mailbox per network (rule A1 of
    /// ADR 0025 section 2.8.4).
    #[error("this network already has a live receiver")]
    ReceiverExists,
    /// No receiver can be opened: the live receivers are at the limit of
    /// [`MAX_NETWORKS`](pigeon_proto::identity_records::MAX_NETWORKS), or the ids ran out.
    #[error("no more receivers can be opened")]
    ReceiverLimit,
    /// The re-check of the own device list already runs: stop it before starting another.
    #[error("the re-check of the own device list is already running")]
    RecheckRunning,
    /// The wait asked of `receive` is longer than [`MAX_RECEIVE_WAIT`](super::MAX_RECEIVE_WAIT);
    /// nothing was queued.
    #[error("the wait of a receive is longer than the limit of the handle")]
    ReceiveWaitTooLong,
    /// No live offer has this id, or it is not the offer whose account was sent: it ended, was
    /// cancelled, or belongs to another handle. Nothing was touched.
    #[error("no live linking offer has this id")]
    UnknownOffer,
    /// The offer was not confirmed yet: no password was checked and nothing was sent; the offer is
    /// still live.
    #[error("the check code of the offer was not confirmed")]
    NotConfirmed,
    /// The check code of the offer was confirmed already.
    #[error("the check code of the offer was confirmed already")]
    AlreadyConfirmed,
    /// No offer can be made: the ids of the offers ran out.
    #[error("no more linking offers can be made")]
    OfferLimit,
    /// The password gate refused: a wrong password, or a key store that could not answer. The
    /// offer is over and no account was sent.
    #[error("the password gate refused")]
    Gate(#[source] ProfileError),
    /// The send of the account failed and the offer is over. A refusal before the put (a removed
    /// device, an own record that cannot be read) left nothing at the node; after a transport
    /// error in the put the account may have reached the new device, so a front end must not tell
    /// the user that it was not sent.
    #[error(transparent)]
    Send(#[from] SendError),
    /// Step four failed, as it fails on an [`ExistingDevice`](crate::linking::ExistingDevice).
    #[error(transparent)]
    StepFour(#[from] StepFourError),
    /// The cursor of a history page is above the end of the conversation: the conversation was
    /// deleted or is shorter than when the cursor was given. Read the first page again.
    #[error("the history cursor is above the end of the conversation")]
    HistoryCursorOutOfRange,
    /// The order of the contact list changed since the page that gave the cursor (a contact was
    /// added, a fetched name moved a row), or another handle gave the cursor: its position would
    /// skip a contact or give one twice. No row was given. Read the first page again.
    #[error("the contact list changed since the cursor was given")]
    ContactListChanged,
    /// The list of the contacts that have something to send changed since the page that gave the
    /// cursor (a copy was sent or queued, a contact was added), or another handle gave the cursor:
    /// its position would skip a contact or give one twice. No row was given. Read the first
    /// page again.
    #[error("the list of contacts to send changed since the cursor was given")]
    ToSendChanged,
    /// The order of the list of conversations changed since the page that gave the cursor (a
    /// message moved a conversation to the top, a conversation or a contact was deleted, a request
    /// was accepted), or another handle gave the cursor: its position would skip a conversation or
    /// give one twice. No row was given. Read the first page again.
    #[error("the list of conversations changed since the cursor was given")]
    ConversationListChanged,
    /// The order of the list of message requests changed since the page that gave the cursor (a
    /// request arrived, was accepted, deleted or evicted), or another handle gave the cursor: its
    /// position would skip a request or give one twice. No row was given. Read the first page
    /// again.
    #[error("the message requests changed since the cursor was given")]
    MessageRequestsChanged,
    /// The delete of a message request was refused: it is no request, it was accepted, or a
    /// record of it does not read back. Nothing was removed.
    #[error(transparent)]
    DeleteRequest(#[from] DeleteRequestError),
    /// The setting that refuses the first messages of strangers does not read back. Until it is
    /// set again it counts as on: this device drops those messages.
    #[error("the setting that refuses strangers is damaged and counts as on until it is set")]
    StrangerSettingDamaged,
    /// The history rows of the conversation are not in the shape the store keeps them in: a page
    /// that reaches the damage is refused until the conversation is deleted (a page that stops
    /// before it is still read).
    #[error("the chat history of the conversation is damaged")]
    HistoryDamaged,
    /// A username command ran and the library stopped it: a reserved name, a rename that comes
    /// too soon, a key or an account that is full at the node, a stale version, or a request that
    /// did not complete. The same error as the call of the [`Profile`](crate::Profile) gives; it
    /// names the refused key kinds and the answer of the node, never a key, an account or a name.
    #[error(transparent)]
    Username(#[from] UsernameError),
    /// The typed username breaks a rule of the format (spec 3.6.3); nothing was queued. It names
    /// the rule, never a character of the name.
    #[error(transparent)]
    UsernameName(#[from] HandleNameError),
    /// The text typed as a full handle, `name#SUFFIX`, is not one (spec 3.6.8); nothing was queued.
    /// It names the rule, never a character of the text.
    #[error(transparent)]
    FullHandle(#[from] FullHandleError),
    /// No username is published in this network, so there is nothing to rename; nothing was sent.
    #[error("no username is published in this network")]
    NoUsername,
    /// The configuration of the usernames of the handle is not valid; nothing was sent. The
    /// built-in standard list never reaches it (a test builds it), and a configuration the
    /// client made was validated then, so it is a guard against a changed constant only.
    #[error("the configuration of the usernames is not valid")]
    UsernameConfig(#[source] UsernameConfigError),
    /// The owner thread panicked. The payload is neither kept nor returned.
    #[error("the owner thread of the handle panicked")]
    ActorPanicked,
}

impl From<LinkingError> for HandleError {
    fn from(error: LinkingError) -> Self {
        Self::Sdk(SdkError::Linking(error))
    }
}
