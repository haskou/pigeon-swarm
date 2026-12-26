// SPDX-License-Identifier: AGPL-3.0-only
//! A message of a contact: the branch of [`ProfileInbox`] that `Route::Contact`
//! takes (spec section 3.11.3; ADR 0011 section 2.6). The dispatcher and the
//! inbox lifecycle are [`super`]; the branch of the own account is
//! `own_account.rs`.
//!
//! A message that is not session-starting is read on the stored record of a
//! sender whose device list the profile holds (the open itself is the one of
//! `established.rs`); a session-starting one is bound to the holder its
//! attached records name and committed (steps 1 to 6 of the decrypt-then-bind
//! list, spec section 3.11.3, as laid out in the documentation of [`super`];
//! `commit.rs` has steps 4 and 5 and the keep, `store.rs` the transaction of
//! step 6). Both hand the grant they carry to the grant gate
//! (`devices/grants/gate.rs`, rows G1 and G2) as a correspondent's.

use pigeon_core::{
    account::Account,
    error::CoreError,
    inbox::{ClaimedSender, Inbox},
    payload::BlobSource,
};
use pigeon_crypto::session::peer::SessionPeer;

use super::{
    Failure, Opened, ProfileInbox, ReceiveError,
    commit::BoundAttached,
    established::{Arrival, Established},
    received::{Home, ReadFrom},
    store::Committed,
};
use crate::profile::{
    AckDue, devices::grants::gate::GrantSource, sessions::seen_verdict::SeenVerdict,
};

impl ProfileInbox<'_> {
    /// `source` in the network this inbox reads.
    fn origin(&self, source: BlobSource) -> ReadFrom<'_> {
        ReadFrom {
            source,
            network: self.network.as_ref(),
        }
    }

    /// A message that is not session-starting, on the stored record of a sender
    /// whose device list the profile holds. The record is read, decrypted on
    /// and written back in one transaction, so a message that was opened is a
    /// ratchet step that was stored (and one that does not open stores nothing).
    pub(super) fn open_established(
        &self,
        inbox: &Inbox,
        account: &Account,
        blob: &[u8],
        claimed: &ClaimedSender,
        source: BlobSource,
    ) -> Result<Opened, Failure> {
        let read = self
            .profile
            .read_contact(&claimed.account_id)?
            .ok_or(ReceiveError::NoActiveHolder)?;
        let holder = read
            .contact
            .holder_of(claimed.device_id)
            .ok_or(ReceiveError::NoActiveHolder)?;
        let sender = SessionPeer::new(read.contact.identity_doc_crypto().keys(), &holder)
            .map_err(CoreError::from)?;
        // A contact's message has no guard of its own inside the transaction.
        let Established {
            outcome: opened,
            standing,
            verdict,
            request,
        } = self.open_established_checking(
            inbox,
            account,
            Arrival {
                blob,
                source,
                list_due: self.list_due(&holder)?,
            },
            &sender,
            || Ok(()),
            Some(holder.account_id()),
        )?;
        match verdict {
            SeenVerdict::Unseen => {}
            SeenVerdict::Shown(seen) => {
                let ack = AckDue::again(self.profile, &holder, opened.message_id(), &seen);
                return Err(Failure::AlreadyShown(ack));
            }
            SeenVerdict::Refused(refusal) => return Err(Failure::Refused(refusal)),
        }
        let bound = GrantSource::of(Some(&holder), &holder, &read.contact);
        self.profile
            .received_holding(
                opened,
                &bound,
                self.origin(source),
                Home::of(request, standing),
            )
            .map_err(|shown| Failure::AlreadyShown(shown.ack))
    }

    /// A session-starting message: steps 1 to 6 of the decrypt-then-bind list
    /// (spec section 3.11.3; ADR 0011 section 2.6).
    pub(super) fn open_first_message(
        &self,
        inbox: &mut Inbox,
        account: &Account,
        blob: &[u8],
        claimed: &ClaimedSender,
        source: BlobSource,
    ) -> Result<Opened, Failure> {
        let read = self.profile.read_contact(&claimed.account_id)?;
        let provisional = read
            .as_ref()
            .and_then(|read| read.contact.holder_of(claimed.device_id));
        let BoundAttached {
            bound,
            sender,
            acceptance,
            records,
        } = self.with_pending_first_message(
            inbox,
            account,
            blob,
            provisional.as_ref(),
            |pending| self.bind_attached(pending, claimed, read.as_ref()),
        )?;
        // The binding named the device with the keys the contact rules accepted: nothing is stored
        // yet, so the refusal leaves the message for the second open. A control message (no text,
        // so no id) names no sender and waits for nothing.
        if bound.message_id().is_some() && self.list_due(&sender)? {
            return Err(Failure::ListDue(*sender.account_id()));
        }
        let Committed {
            outcome,
            verdict,
            request,
        } = self.commit_keeping_what_was_learned(
            inbox,
            &sender,
            read.as_ref(),
            &acceptance,
            records.as_ref(),
            bound,
        )?;
        // The commit stored the contact, the spent prekey, the base key and the session;
        // a text shown before, or whose sender time is refused, is not shown. The first sight of
        // a request never gets here with such a text: its commit rolled back (`store/requests.rs`).
        match verdict {
            SeenVerdict::Unseen => {}
            SeenVerdict::Shown(seen) => {
                let ack = AckDue::again(self.profile, &sender, outcome.message_id(), &seen);
                return Err(Failure::AlreadyShown(ack));
            }
            SeenVerdict::Refused(refusal) => return Err(Failure::Refused(refusal)),
        }
        // The attached list bound the message but confirms nothing: only a list
        // served in this open does (`pigeon_core::send::fetched_lists`, the receive side).
        let standing = self.profile.lists_fetched.confirm(&sender);
        let bound = GrantSource::of(
            provisional.as_ref(),
            &sender,
            &acceptance.acceptance.contact,
        );
        self.profile
            .received_holding(
                outcome,
                &bound,
                self.origin(source),
                Home::of(request, standing),
            )
            .map_err(|shown| Failure::AlreadyShown(shown.ack))
    }
}
