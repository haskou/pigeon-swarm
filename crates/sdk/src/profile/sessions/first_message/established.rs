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
use pigeon_store::sessions::SessionRows;

use super::{
    Failure, ProfileInbox, ReceiveError, contention,
    store::{check_established_request_in, keep_request_text_in},
};
use crate::profile::{
    SpentListFetch,
    sessions::seen_verdict::{SeenText, SeenVerdict, seen_verdict_in},
};

/// What the open of an established message came to inside its transaction.
pub(super) struct Established {
    /// The message as the ratchet step opened it.
    pub(super) outcome: OpenOutcome,
    /// The holder's confirmation, if a list served in this open gave one.
    pub(super) standing: Option<ConfirmedSender<SpentListFetch>>,
    /// What the seen ids of the sender say of the id and the sender time of its text.
    pub(super) verdict: SeenVerdict,
    /// Whether the message brought a new text to an open message request: it was kept with the
    /// request or was over its bound, and is not handed out.
    pub(super) request: bool,
}

/// The blob an open is given, the queue it came from and whether the message of a contact waits
/// for the list of the contact (`list_due.rs`): read before the open, acted on only after the open
/// authenticated the device.
#[derive(Clone, Copy)]
pub(super) struct Arrival<'a> {
    pub(super) blob: &'a [u8],
    pub(super) source: BlobSource,
    pub(super) list_due: bool,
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
        let arrival = Arrival {
            blob,
            source,
            list_due: false,
        };
        let opened =
            self.open_established_checking(inbox, account, arrival, sender, in_transaction, None)?;
        Ok((opened.outcome, opened.standing))
    }

    /// [`ProfileInbox::open_established_with`] that also gives the verdict of the seen ids of
    /// `shown_by` on the id and the sender time of the text (`seen_verdict.rs`), inside the
    /// transaction of the ratchet step and after the message opened. A hit or a refusal commits
    /// the step unchanged and is returned, never acted on here; a stored record that does not
    /// read back rolls the step back. A new text of an open message request is kept with the
    /// request in that transaction (`store/request_text.rs`).
    pub(super) fn open_established_checking(
        &self,
        inbox: &Inbox,
        account: &Account,
        arrival: Arrival<'_>,
        sender: &SessionPeer,
        in_transaction: impl FnOnce() -> Result<(), ReceiveError>,
        shown_by: Option<&AccountId>,
    ) -> Result<Established, Failure> {
        let (outcome, verdict, request) = self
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
                let open_request = match shown_by {
                    Some(account) => check_established_request_in(transaction, account)?,
                    None => false,
                };
                let mut request = false;
                let verdict = match (shown_by, outcome.message_id(), outcome.sender_time_ms()) {
                    (Some(account), Some(id), Some(sender_time_ms)) => {
                        let now_ms = self.profile.verdict_clock_ms()?;
                        let text = SeenText {
                            account,
                            id,
                            sender_time_ms,
                            now_ms,
                        };
                        let verdict = seen_verdict_in(transaction, &text)?;
                        if open_request {
                            let sender = sender.device();
                            request = keep_request_text_in(
                                transaction,
                                sender,
                                &outcome,
                                &verdict,
                                now_ms,
                                self.network.as_ref(),
                            )?;
                        }
                        verdict
                    }
                    _ => SeenVerdict::Unseen,
                };
                // Only a text that would be shown waits for the list: a copy shown before and a
                // control message name no sender.
                if arrival.list_due
                    && matches!(verdict, SeenVerdict::Unseen)
                    && !outcome.is_control()
                {
                    return Err(ReceiveError::ContactListDue);
                }
                Ok((outcome, verdict, request))
            })
            .map_err(|error| match error {
                ReceiveError::ContactListDue => Failure::ListDue(*sender.device().account_id()),
                other => Failure::InboxIntact(contention(other)),
            })?;
        let standing = self.profile.lists_fetched.confirm(sender.device());
        Ok(Established {
            outcome,
            standing,
            verdict,
            request,
        })
    }
}
