// SPDX-License-Identifier: AGPL-3.0-only
//! What the user reads of an opened message, for the tests that ask for its text: the text an open
//! hands out, or, for a message request, the newest text the profile stores with the request. A
//! test that asks for the text of a request so fails when the open stored none.

use std::ops::Deref;

use pigeon_core::{account::Account, payload::BlobSource};
use zeroize::Zeroizing;

use super::{Held, ProfileInbox, ReceiveError, Received, Replies};
use crate::identifiers::AccountId;

/// An opened message with the text its profile stored, if it is of a request.
pub(crate) struct Read {
    received: Received,
    stored: Option<Zeroizing<Vec<u8>>>,
}

impl Read {
    /// The text the user reads.
    pub(crate) fn as_slice(&self) -> &[u8] {
        match &self.received {
            Received::Request(_) => self
                .stored
                .as_ref()
                .expect("a text was expected with the request, and none is stored"),
            handed_out => handed_out.as_slice(),
        }
    }
}

impl Deref for Read {
    type Target = Received;

    fn deref(&self) -> &Received {
        &self.received
    }
}

impl std::fmt::Debug for Read {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.received.fmt(formatter)
    }
}

impl ProfileInbox<'_> {
    /// [`ProfileInbox::open`], with the text the user reads.
    pub(crate) fn read(&mut self, account: &Account, blob: &[u8]) -> Result<Read, ReceiveError> {
        self.read_from(account, blob, BlobSource::Mailbox)
            .map(|(read, _)| read)
    }

    /// [`ProfileInbox::open_from`], with the text the user reads.
    pub(crate) fn read_from(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<(Read, Option<Held>), ReceiveError> {
        self.read_handing(account, blob, source)
            .map(|(read, replies)| (read, replies.held))
    }

    /// [`ProfileInbox::open_handing`], with the text the user reads.
    pub(crate) fn read_handing(
        &mut self,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
    ) -> Result<(Read, Replies), ReceiveError> {
        let (received, replies) = self.open_handing(account, blob, source)?;
        let stored = match &received {
            Received::Request(requester) => {
                let texts = self
                    .profile
                    .message_request_texts(&AccountId::from_crypto(*requester))
                    .expect("the request of an opened message reads back");
                // With a text that was not kept, the newest stored one may be of an earlier
                // message.
                let every_text_is_kept = !texts.text_not_kept();
                let newest = texts.into_texts().pop();
                newest
                    .filter(|_| every_text_is_kept)
                    .map(crate::messenger::MessageRequestText::into_text)
            }
            _ => None,
        };
        Ok((Read { received, stored }, replies))
    }
}
