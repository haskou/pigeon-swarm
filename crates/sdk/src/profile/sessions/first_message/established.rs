// SPDX-License-Identifier: AGPL-3.0-only
//! The open of a message that is not session-starting, for a contact and for a
//! sibling device of the own account alike (step 2 of the decrypt-then-bind
//! list, spec section 3.11.3; ADR 0011 section 2.6): the record of the sender is
//! read, decrypted on and written back in one transaction.
//! The branches differ in who the holder is, whose keys the peer has and what
//! the transaction asks again; `contact.rs` and `own_account.rs` pass those.

use pigeon_core::payload::BlobSource;
use pigeon_core::{
    account::Account, error::CoreError, inbox::Inbox, inbox::OpenOutcome,
    send::fetched_lists::ConfirmedSender,
};
use pigeon_crypto::{
    identity_records::{AccountKeys, device_list::RemoteDevice},
    session::peer::SessionPeer,
};
use pigeon_store::sessions::SessionRows;

use super::{Failure, ProfileInbox, ReceiveError, contention};
use crate::profile::VerifiedListFetch;

impl ProfileInbox<'_> {
    /// Opens the established-session `blob` from `holder`, whose identity is in
    /// `peer_keys`, on its stored record, and returns the outcome with the
    /// confirmation of the holder, if a list served in this open gave one: the
    /// sender is named only then (`pigeon_core::send::fetched_lists`, the receive side), never
    /// from the envelope.
    ///
    /// `in_transaction` runs first inside the transaction that writes the
    /// ratchet step, so a fact the caller read before (a holder of the own
    /// lists) is asked again where the write sees it; an error from it rolls
    /// the transaction back and is returned.
    ///
    /// # Errors
    /// [`Failure::InboxIntact`]: the blob does not open on the record, the
    /// guard refused, or a store error (a compare-and-swap lost to another
    /// handle is [`ReceiveError::Contended`]); nothing is stored.
    pub(super) fn open_established_with(
        &self,
        inbox: &Inbox,
        (account, blob, source): (&Account, &[u8], BlobSource),
        (holder, peer_keys): (&RemoteDevice, &AccountKeys),
        in_transaction: impl FnOnce() -> Result<(), ReceiveError>,
    ) -> Result<(OpenOutcome, Option<ConfirmedSender<VerifiedListFetch>>), Failure> {
        let sender = SessionPeer::new(peer_keys, holder).map_err(CoreError::from)?;
        let opened = self
            .profile
            .transact_with::<_, ReceiveError>(|transaction| {
                in_transaction()?;
                Ok(inbox.open_established(
                    account,
                    blob,
                    &sender,
                    &mut SessionRows::new(transaction),
                    source,
                )?)
            })
            .map_err(|error| Failure::InboxIntact(contention(error)))?;
        let standing = self.profile.lists_fetched.confirm(holder);
        Ok((opened, standing))
    }
}
