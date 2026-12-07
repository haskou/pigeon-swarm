// SPDX-License-Identifier: AGPL-3.0-only
//! The open of a message that is not session-starting, for a contact and for a
//! sibling device of the own account alike (step 2 of the decrypt-then-bind
//! list, spec section 3.11.3; ADR 0011 section 2.6): the record of the sender is
//! read, decrypted on and written back in one transaction.
//! The branches differ in who the holder is, whose keys the peer has and what
//! the transaction asks again; `contact.rs` and `own_account.rs` pass those.

use pigeon_core::payload::BlobSource;
use pigeon_core::{
    account::Account, inbox::Inbox, inbox::OpenOutcome, send::fetched_lists::ConfirmedSender,
};
use pigeon_crypto::{account::AccountId, session::peer::SessionPeer};
use pigeon_store::{
    seen_messages::{self, Seen},
    sessions::SessionRows,
};

use super::{Failure, ProfileInbox, ReceiveError, contention};
use crate::profile::SpentListFetch;

/// What the open of an established message came to inside its transaction.
pub(super) struct Established {
    /// The message as the ratchet step opened it.
    pub(super) outcome: OpenOutcome,
    /// The holder's confirmation, if a list served in this open gave one.
    pub(super) standing: Option<ConfirmedSender<SpentListFetch>>,
    /// What the seen ids of the sender hold for the id of its text: `Some` is a copy of a text
    /// shown before.
    pub(super) shown: Option<Seen>,
}

/// The blob an open is given and the queue it came from.
#[derive(Clone, Copy)]
pub(super) struct Arrival<'a> {
    pub(super) blob: &'a [u8],
    pub(super) source: BlobSource,
}

impl ProfileInbox<'_> {
    /// Opens the established-session `blob` from `sender` on its stored
    /// record; returns the outcome with the holder's confirmation if a list
    /// served in this open gave one: the sender is named only then, never from
    /// the envelope. `in_transaction` runs in the
    /// ratchet-step transaction; its error rolls it back.
    pub(super) fn open_established_with(
        &self,
        inbox: &Inbox,
        account: &Account,
        blob: &[u8],
        source: BlobSource,
        sender: &SessionPeer,
        in_transaction: impl FnOnce() -> Result<(), ReceiveError>,
    ) -> Result<(OpenOutcome, Option<ConfirmedSender<SpentListFetch>>), Failure> {
        let arrival = Arrival { blob, source };
        let opened =
            self.open_established_checking(inbox, account, arrival, sender, in_transaction, None)?;
        Ok((opened.outcome, opened.standing))
    }

    /// [`ProfileInbox::open_established_with`] that also looks the id of the text up in the seen
    /// ids of `shown_by`, inside the transaction of the ratchet step and after the message
    /// opened. A hit commits the step unchanged and is returned, never acted on here; a stored id
    /// that does not read back rolls the step back.
    pub(super) fn open_established_checking(
        &self,
        inbox: &Inbox,
        account: &Account,
        arrival: Arrival<'_>,
        sender: &SessionPeer,
        in_transaction: impl FnOnce() -> Result<(), ReceiveError>,
        shown_by: Option<&AccountId>,
    ) -> Result<Established, Failure> {
        let (outcome, shown) = self
            .profile
            .transact_with::<_, ReceiveError>(|transaction| {
                in_transaction()?;
                let outcome = inbox.open_established(
                    account,
                    arrival.blob,
                    sender,
                    &mut SessionRows::new(transaction),
                    arrival.source,
                )?;
                let shown = match (shown_by, outcome.message_id()) {
                    (Some(account), Some(id)) => {
                        seen_messages::lookup_in(transaction, account, id)?
                    }
                    _ => None,
                };
                Ok((outcome, shown))
            })
            .map_err(|error| Failure::InboxIntact(contention(error)))?;
        let standing = self.profile.lists_fetched.confirm(sender.device());
        Ok(Established {
            outcome,
            standing,
            shown,
        })
    }
}
