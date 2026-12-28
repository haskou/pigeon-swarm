// SPDX-License-Identifier: AGPL-3.0-only
//! The inbox hook of rule A1 (ADR 0025 section 2.8.4): which blobs of the
//! own-device mailbox the linking handler takes, and the guarantee that a blob
//! it takes never reaches the normal inbox.
//!
//! The mailbox of this device holds blobs from correspondents and, while a
//! linking is pending, the one reply of the new device. A blob whose clear
//! header names the pending temporary identity and device 1 belongs to the
//! linking handler and to nobody else. If the handler then drops it (it does
//! not decrypt on the pending session, it is a `PreKeySignalMessage`, it is a
//! second message), it is **dropped**, not handed on: the normal handler would
//! otherwise open a `PreKeySignalMessage` for that address and start a session
//! with the temporary identity.

use pigeon_core::send::fetched_lists::ConfirmedSender;
use pigeon_crypto::account::AccountId;
use zeroize::Zeroizing;

use super::{ExistingDevice, accept::ReplyEvent};
use crate::identifiers::AccountId as SdkAccountId;
use crate::{
    identifiers::DeviceId,
    linking::LinkingError,
    profile::{HistoryWriteError, SpentListFetch},
};

/// What one blob of the own mailbox came to, for every reader of that mailbox
/// that asks the linking state first (rule A1): the profile inbox
/// (`ProfileInbox::open_or_link`) and the messenger's
/// [`Receiver`](crate::Receiver).
#[expect(
    clippy::exhaustive_enums,
    reason = "what one received blob was (message, unconfirmed message, message request, control, linking): the five kinds, which a caller must each handle"
)]
pub enum InboxOutcome {
    /// An ordinary message whose sender a `DeviceList` served in this open of
    /// the profile confirmed: its text, opened by the normal handler, and its
    /// sender, the device whose session opened it. A write grant it carried is
    /// not in it (ADR 0021 section 2.5).
    Message(Zeroizing<Vec<u8>>, MessageSender),
    /// An ordinary message of an accepted correspondent whose device no `DeviceList` served in this
    /// open of the profile confirmed: its text, opened by the normal handler, and no
    /// sender. Show it without any sender name: after a restore the device can
    /// be one the contact revoked (ADR 0002 section 2.10, R7 receive side). A
    /// [`Receiver`](crate::Receiver) that has a directory connection fetches the
    /// list of an accepted correspondent before it hands out the first message
    /// of that contact, and leaves the message at the node while no node
    /// answers, so this outcome is a message of a contact for whom the node has
    /// no usable list or none answered in time, or of a reader with no
    /// directory connection. It is in no history and nobody is acknowledged. A
    /// send to the contact fetches the list too. A text of
    /// a message request never comes out here. A write grant it carried is not in it.
    UnconfirmedMessage(Zeroizing<Vec<u8>>),
    /// A message of an account that is no accepted correspondent: it made a message request, or
    /// brought a text to an open one. The text is not in it. It is stored with the request, or was
    /// not kept because the request is at its bound; [`Handle::message_request_texts`] and
    /// [`Profile::message_request_texts`] read what is there and say so. The sender is
    /// acknowledged nothing before the user accepts the request.
    ///
    /// [`Handle::message_request_texts`]: crate::Handle::message_request_texts
    /// [`Profile::message_request_texts`]: crate::Profile::message_request_texts
    MessageRequest {
        /// The account of the request. Its device is authenticated by the session, and no list
        /// served in this open is needed for it: show it as an unconfirmed sender.
        account: SdkAccountId,
    },
    /// A control message (a grant-only message, ADR 0021 section 2.5): there
    /// is nothing to show, store in a history or hand to a binding. The
    /// account-only [`Receiver`](crate::Receiver) never yields it.
    Control,
    /// The blob was the linking handler's; this is what it did.
    Linking(ReplyEvent),
}

/// Who sent an [`InboxOutcome::Message`]: the account and the device of the
/// session the message opened on, which libsignal authenticated, and which a
/// `DeviceList` a node served in this open of the profile showed as the active
/// holder of its id.
///
/// The sender is never read from the clear header of the blob nor from the
/// envelope inside it: a header that names a contact on the session of another
/// device does not decrypt, and an envelope that names another device than the
/// session is refused, so no message is returned for either. Made only from the
/// confirmation of the profile (`pigeon_core::send::fetched_lists`, the receive side);
/// a message of an accepted account with no confirmation is an
/// [`InboxOutcome::UnconfirmedMessage`], which carries no sender at all.
///
/// Public data (an account id and a device id), but it names a contact: no
/// `Clone`, `Debug`, `Serialize` or `Display`, so it is not copied out of the
/// message or written to a log by accident.
pub struct MessageSender {
    sender: ConfirmedSender<SpentListFetch>,
    history: Option<HistoryWriteError>,
}

impl MessageSender {
    /// The sender of a message whose standing the profile confirmed, and why
    /// the message has no row in the chat history (`None`: it has one).
    pub(crate) const fn confirmed(
        sender: ConfirmedSender<SpentListFetch>,
        history: Option<HistoryWriteError>,
    ) -> Self {
        Self { sender, history }
    }

    /// Why this message is not in the local chat history; `None` when it is
    /// stored, and also `None` for a message of one of the own devices, which
    /// is never stored. The message itself is handed out whatever the write
    /// did, so a front end that shows it from here still has it.
    #[must_use]
    pub const fn history_error(&self) -> Option<HistoryWriteError> {
        self.history
    }

    /// The account that sent the message.
    #[must_use]
    pub(crate) fn account_id_crypto(&self) -> &AccountId {
        self.sender.as_ref().account_id()
    }

    /// The account that sent the message.
    #[must_use]
    pub fn account_id(&self) -> SdkAccountId {
        SdkAccountId::from_crypto(*self.account_id_crypto())
    }

    /// The device of that account that sent the message.
    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        DeviceId::from_crypto(self.sender.as_ref().device_id())
    }
}

impl ExistingDevice {
    /// Routes one blob read from this device's own mailbox.
    ///
    /// - `Ok(Some(event))`: the blob names the pending temporary identity, so
    ///   the linking handler took it ([`ExistingDevice::handle_reply_blob`])
    ///   and it must not be given to the normal inbox, whatever `event` is,
    ///   `Dropped` included.
    /// - `Ok(None)`: the blob is not for the linking handler (no linking is
    ///   pending, or the header names another sender): give it to the normal
    ///   inbox.
    ///
    /// # Errors
    ///
    /// [`LinkingError::ReplyUnreadable`], as for
    /// [`ExistingDevice::handle_reply_blob`]; the blob was the handler's and the
    /// linking is over, so it is not handed on either.
    pub fn route_inbox_blob(&mut self, blob: &[u8]) -> Result<Option<ReplyEvent>, LinkingError> {
        if !self.names_the_pending_identity(blob) {
            return Ok(None);
        }
        self.handle_reply_blob(blob).map(Some)
    }
}

#[cfg(test)]
mod tests;
