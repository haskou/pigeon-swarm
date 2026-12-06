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

use super::{Failure, Opened, ProfileInbox, ReceiveError, commit::BoundAttached};
use crate::profile::devices::grants::gate::{GrantSource, Held};

impl ProfileInbox<'_> {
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
        let (opened, standing) =
            self.open_established_with(inbox, account, blob, source, &sender, || Ok(()))?;
        let bound = GrantSource::of(Some(&holder), &holder, &read.contact);
        let (message, held, replies) = self
            .profile
            .received_holding(opened, &bound, source, standing);
        Ok((message, held.map(Held::Correspondent), replies))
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
        let outcome = self.commit_keeping_what_was_learned(
            inbox,
            &claimed.account_id,
            read.as_ref(),
            &acceptance,
            records.as_ref(),
            bound,
        )?;
        // The attached list bound the message but confirms nothing: only a list
        // served in this open does (`pigeon_core::send::fetched_lists`, the receive side).
        let standing = self.profile.lists_fetched.confirm(&sender);
        let bound = GrantSource::of(
            provisional.as_ref(),
            &sender,
            &acceptance.acceptance.contact,
        );
        let (message, held, replies) = self
            .profile
            .received_holding(outcome, &bound, source, standing);
        Ok((message, held.map(Held::Correspondent), replies))
    }
}
