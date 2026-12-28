// SPDX-License-Identifier: AGPL-3.0-only
//! The errors of the owned handle: what its own machinery refuses, and the [`SdkError`] of the
//! operation it ran.

use pigeon_core::full_handle::FullHandleError;
use pigeon_crypto::handle::name::HandleNameError;

use crate::{
    AnswerError, ContactDeviceChangeError,
    error::{DeleteRequestError, SdkError, TrustError},
    linking::{LinkingError, SendError, StepFourError},
    profile::{
        ProfileError,
        own_exit::OwnExitError,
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
    /// The queue of the call is full, the one of the commands or of the reads: nothing was queued
    /// and the payload was dropped.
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
    /// ADR 0025 section 2.8.4), and a text goes out by
    /// [`Handle::send_unsent`](super::Handle::send_unsent), not by
    /// [`Handle::keep_text`](super::Handle::keep_text).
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
    /// The password gate refused, for any cause: a wrong password, or a key store that could not
    /// answer. The profile is open and the handle goes on. Of a
    /// [`link_send`](crate::Handle::link_send) the offer is over and no account was sent; of a
    /// [`delete_this_device_profile`](crate::Handle::delete_this_device_profile) nothing was
    /// deleted.
    #[error("the password gate refused")]
    Gate(#[source] ProfileError),
    /// The profile cannot be deleted while a linking sends the account: no password was checked
    /// and nothing was changed. The send takes about 12 minutes at most.
    #[error("the account is being sent to a new device")]
    LinkingSendRunning,
    /// The deletion of the profile started after the session was closed, and did not end as asked:
    /// the error says what was removed and what is left. The handle is over and the lock of the
    /// profile is free.
    #[error("the deletion of the profile did not end as asked")]
    Deletion(#[source] OwnExitError),
    /// The change of the password was refused, before its write or because the write failed: nothing
    /// was changed, the old password stays the one, and the handle goes on. A wrong current
    /// password, a new password that breaks a rule (with the place of the character), a key store
    /// that could not answer and an error of the disk are all this one variant.
    #[error("the password was not changed")]
    PasswordUnchanged(#[source] ProfileError),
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
    /// The conversation holds no message at the place that was named: the message was deleted, or
    /// it is one of another conversation. Nothing changed. Read the page again.
    #[error("the conversation holds no message at this place")]
    HistoryMessageUnknown,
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
    /// The account has no message request: it was never seen, or its request was accepted, deleted
    /// or evicted. No text was given.
    #[error("the account has no message request")]
    NoMessageRequest,
    /// The texts of a message request are not the ones this device stored. No text was given, and
    /// an accept, a send or an add that met it accepted nobody and sent nothing; the request can
    /// only be deleted
    /// ([`Handle::delete_message_request`](super::Handle::delete_message_request)).
    #[error("the message request is damaged")]
    MessageRequestDamaged,
    /// The delete of a message request was refused: it is no request, it was accepted, a record of
    /// it does not read back, or the history counter of another conversation does not. Nothing was
    /// removed.
    #[error(transparent)]
    DeleteRequest(#[from] DeleteRequestError),
    /// The answer to an own-device change was refused: the change is unknown (never listed by this
    /// handle, or replaced by a newer list), or it was answered already and the first answer
    /// stands. Nothing was written. A record that does not read or a store that fails is
    /// [`HandleError::Sdk`], not this.
    #[error(transparent)]
    OwnDeviceAnswer(#[from] AnswerError),
    /// The acknowledgement of a line about the devices of a contact was refused: another handle
    /// listed it. Nothing was read or written; list the lines again. A record that does not read
    /// or a store that fails is [`HandleError::Sdk`], not this.
    #[error(transparent)]
    ContactDeviceChange(#[from] ContactDeviceChangeError),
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
    /// names the refused key kinds and the answer of the node, never a key or an account.
    /// [`UsernameError::NodeRefused`] holds the username of the refused step in its field, for the
    /// program; the `Display` and `Debug` texts show no username.
    #[error(transparent)]
    Username(UsernameError),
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

impl From<UsernameError> for HandleError {
    /// A device that may not sign or send gets the error that every other operation gives it, not
    /// one of the usernames.
    fn from(error: UsernameError) -> Self {
        match error {
            UsernameError::NotPermitted(error) => Self::Sdk(error),
            error => Self::Username(error),
        }
    }
}

impl From<LinkingError> for HandleError {
    fn from(error: LinkingError) -> Self {
        Self::Sdk(SdkError::Linking(error))
    }
}
