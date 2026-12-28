// SPDX-License-Identifier: AGPL-3.0-only
//! The normal handler of a blob the linking state left alone, behind a seam.
//!
//! [`Receiver`](super::Receiver) gives every blob of either source to the
//! linking state first (rule A1 of ADR 0025 section 2.8.4) and only then to the
//! handler. The seam exists so that a test can see which blobs reach the handler
//! and from which source: the blob that matters, a first message from the
//! temporary identity, can only be sealed with that identity's private key, which
//! no caller of the SDK holds, so the order cannot be proven with a message the
//! real inbox would open. The production handler is
//! [`ProfileOpens`], over `ProfileInbox::open`.

use crate::profile::{ProfileInbox, ReceiveError, Received, Replies};
use pigeon_core::{account::Account, payload::BlobSource};

/// Opens one blob of `source` as a message.
pub(crate) trait Opens {
    /// What `blob` came to for `account`: its text, or a control message.
    ///
    /// # Errors
    /// [`ReceiveError`] for a blob that does not open.
    fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Received, ReceiveError>;

    /// What the last [`Opens::open`] handed the receiver, taken out ([`Replies`]:
    /// the grant held for its gate, the answer to an intro, the acknowledgement of
    /// a text, the account of a grant): empty when it handed nothing. No default:
    /// a handler says what it hands, so none drops a reply by forgetting it.
    fn take_replies(&mut self) -> Replies;
}

/// The production handler: the inbox of the profile.
pub(crate) struct ProfileOpens<'profile> {
    inbox: ProfileInbox<'profile>,
    /// What the last open handed the receiver, assigned (never kept from an
    /// earlier open) by every open.
    replies: Replies,
}

impl<'profile> ProfileOpens<'profile> {
    /// A handler over `inbox`.
    pub(crate) fn new(inbox: ProfileInbox<'profile>) -> Self {
        Self {
            inbox,
            replies: Replies::default(),
        }
    }
}

impl Opens for ProfileOpens<'_> {
    fn open(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<Received, ReceiveError> {
        let (received, replies) = match self.inbox.open_handing(account, blob, source) {
            Ok((received, replies)) => (Ok(received), replies),
            // A copy of a text shown before is refused, and still owed an acknowledgement
            // when it comes from an accepted correspondent.
            Err(ReceiveError::AlreadyShown) => (
                Err(ReceiveError::AlreadyShown),
                Replies {
                    ack: self.inbox.take_duplicate_ack(),
                    ..Replies::default()
                },
            ),
            // The account the open authenticated and no list of this open confirms: the receiver
            // fetches its list, or holds the blob until it is fetched.
            Err(ReceiveError::ContactListDue) => (
                Err(ReceiveError::ContactListDue),
                Replies {
                    list_due: self.inbox.take_list_due(),
                    ..Replies::default()
                },
            ),
            Err(error) => (Err(error), Replies::default()),
        };
        self.replies = replies;
        received
    }

    fn take_replies(&mut self) -> Replies {
        std::mem::take(&mut self.replies)
    }
}
