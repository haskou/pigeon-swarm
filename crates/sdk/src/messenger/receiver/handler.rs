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

use pigeon_core::{account::Account, payload::BlobSource};
use pigeon_crypto::account::AccountId;

use crate::profile::{
    AckDue, ProfileInbox, ReceiveError, Received, Replies,
    devices::grants::gate::{Held, IntroAnswer},
};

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

    /// The grant the last [`Opens::open`] held for its gate (`Held`: the
    /// receive-side R3 of a correspondent, the keep of a sibling), taken out:
    /// `None` when it held none, and for a handler that never holds one.
    fn take_held(&mut self) -> Option<Held> {
        None
    }

    /// The answer the last [`Opens::open`] of a blob from the intro queue handed
    /// the receiver (an accepted correspondent's message, spec section 4.5.5,
    /// way 2, third bullet), taken out: `None` when it handed none, and for a
    /// handler that never hands one.
    fn take_intro_answer(&mut self) -> Option<IntroAnswer> {
        None
    }

    /// The acknowledgement the last [`Opens::open`] of an accepted
    /// correspondent's text handed the receiver, taken out: `None` when it
    /// handed none, and for a handler that never hands one.
    fn take_ack_due(&mut self) -> Option<AckDue> {
        None
    }

    /// The account whose device sent the message the last [`Opens::open`] opened, when that
    /// message carried a write grant, taken out: `None` otherwise, and for a handler that never
    /// reports one. The receiver then sends what is owed that account.
    fn take_granted(&mut self) -> Option<AccountId> {
        None
    }
}

/// The production handler: the inbox of the profile.
pub(crate) struct ProfileOpens<'profile> {
    inbox: ProfileInbox<'profile>,
    /// What the last open held, assigned (never kept from an earlier open) by
    /// every open.
    held: Option<Held>,
    /// The answer token the last open minted, assigned the same way.
    answer: Option<IntroAnswer>,
    /// The acknowledgement the last open minted, assigned the same way.
    ack: Option<AckDue>,
    /// The account of the grant the last open carried, assigned the same way.
    granted: Option<AccountId>,
}

impl<'profile> ProfileOpens<'profile> {
    /// A handler over `inbox`.
    pub(crate) const fn new(inbox: ProfileInbox<'profile>) -> Self {
        Self {
            inbox,
            held: None,
            answer: None,
            ack: None,
            granted: None,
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
        let opened = self.inbox.open_handing(account, blob, source);
        let (received, held, replies) = match opened {
            Ok((received, held, replies)) => (Ok(received), held, replies),
            // A copy of a text shown before is refused, and still owed an acknowledgement
            // when it comes from an accepted correspondent.
            Err(ReceiveError::AlreadyShown) => (
                Err(ReceiveError::AlreadyShown),
                None,
                Replies {
                    ack: self.inbox.take_duplicate_ack(),
                    ..Replies::default()
                },
            ),
            Err(error) => (Err(error), None, Replies::default()),
        };
        self.held = held;
        self.answer = replies.answer;
        self.ack = replies.ack;
        self.granted = replies.granted;
        received
    }

    fn take_held(&mut self) -> Option<Held> {
        self.held.take()
    }

    fn take_intro_answer(&mut self) -> Option<IntroAnswer> {
        self.answer.take()
    }

    fn take_ack_due(&mut self) -> Option<AckDue> {
        self.ack.take()
    }

    fn take_granted(&mut self) -> Option<AccountId> {
        self.granted.take()
    }
}
