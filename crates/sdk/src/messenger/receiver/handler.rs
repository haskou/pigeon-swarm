// SPDX-License-Identifier: AGPL-3.0-only
//! The normal handler of a blob the linking state left alone, behind a seam.
//!
//! [`Receiver`](super::Receiver) gives every blob of either source to the
//! linking state first (rule A1 of ADR 0025 section 2.8.4) and only then to the
//! handler. The seam exists so that a test can see which blobs reach the handler
//! and from which source: the blob that matters, a first message from the
//! temporary identity, can only be sealed with that identity's private key, which
//! no caller of the SDK holds, so the order cannot be proven with a message the
//! real inbox would open (PS-735). The production handler is
//! [`ProfileOpens`], over `ProfileInbox::open`.

use pigeon_core::{account::Account, payload::BlobSource};

use crate::profile::{
    ProfileInbox, ReceiveError, Received,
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
}

/// The production handler: the inbox of the profile.
pub(crate) struct ProfileOpens<'profile> {
    inbox: ProfileInbox<'profile>,
    /// What the last open held, assigned (never kept from an earlier open) by
    /// every open.
    held: Option<Held>,
    /// The answer token the last open minted, assigned the same way.
    answer: Option<IntroAnswer>,
}

impl<'profile> ProfileOpens<'profile> {
    /// A handler over `inbox`.
    pub(crate) const fn new(inbox: ProfileInbox<'profile>) -> Self {
        Self {
            inbox,
            held: None,
            answer: None,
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
        let (received, held, answer) = match opened {
            Ok((received, held, answer)) => (Ok(received), held, answer),
            Err(error) => (Err(error), None, None),
        };
        self.held = held;
        self.answer = answer;
        received
    }

    fn take_held(&mut self) -> Option<Held> {
        self.held.take()
    }

    fn take_intro_answer(&mut self) -> Option<IntroAnswer> {
        self.answer.take()
    }
}
