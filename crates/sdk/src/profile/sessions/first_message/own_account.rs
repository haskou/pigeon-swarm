// SPDX-License-Identifier: AGPL-3.0-only
//! A message that names the own account: a sibling device of this account (ADR
//! 0011 section 2.6, merge list, point 6, for an owner device and its own
//! account; spec sections 3.10.4 point 6 and 3.11.3 step 1).
//!
//! **The route.** [`ProfileInbox::route_of`] runs once per blob, right after the
//! envelope is peeked and before anything is read, decrypted or built:
//!
//! - the account the envelope names (its identity key and its `pq_key_hash`
//!   claim together) is the own account: [`Route::Own`];
//! - the envelope carries the own classical identity key with another claim: it
//!   names another account (one classical key belongs to many accounts, so the
//!   key alone never decides) and is refused with
//!   [`ReceiveError::OwnKeyForeignClaim`], at the price of one compare. No
//!   notice is raised: the claim is unsigned, so a notice built on it would be a
//!   forgeable alarm;
//! - anything else is a contact's message: [`Route::Contact`].
//!
//! **The own branch** never reads a contact row and never stores one. The holder
//! of the claimed device id is read from the own lists (`Profile::own_holder`:
//! the kept list, minus the keys the observed set holds as revoked), so a
//! sibling that is revoked, on standby or unknown is refused with
//! [`ReceiveError::OwnHolderNotKept`] (the receiver then fetches the own list
//! once per profile open, opens the blob again and takes the second result as
//! final; spec section 3.10.4 point 4) or, for a device whose own key is
//! revoked, [`ReceiveError::NoActiveHolder`], and nothing is stored. A first
//! message carries the sender's own `DeviceList`; it goes through the
//! observation step (`Profile::observe_received_own_list`, ADR 0027 section
//! 2.2) and what that learns is stored whether the message is accepted or not,
//! but it teaches the holder nothing: the kept list changes only by a keep or
//! by the adoption of a list a node served on a learning fetch, never by a list
//! attached to a message (ADR 0027 section 2.1). The attached `IdentityDoc` is neither verified nor stored: the keys of
//! the own account come from the seed. The commit asks for the holder again
//! inside its transaction, so a revocation committed between the bind and the
//! commit refuses the message and stores no session.
//!
//! **The grant.** A message of a sibling carries one own-device grant batch
//! (spec section 3.8.11). Once the message is accepted, the grant gate (`devices/grants/gate.rs`)
//! reads it ([`Profile::hold_own_grant`]); the open hands out what passes as a
//! held grant and the receiver keeps it. The record the message came on, `0x01`
//! or `0x02`, is never promoted by it, and the message outcome never depends on
//! the grant.

use pigeon_core::{
    account::Account,
    error::CoreError,
    inbox::{ClaimedSender, Inbox, OpenOutcome},
    payload::BlobSource,
};
use pigeon_crypto::{
    identity_records::device_list::RemoteDevice,
    session::{binding::BindingError, peer::SessionPeer},
};
use pigeon_store::sessions::SessionRows;

use super::{
    Failure, ProfileInbox, ReceiveError, contention,
    store::{CommitScope, before_commit},
};
use crate::{
    directory::OwnAccount,
    profile::{
        devices::grants::{gate::Held, receive::Received},
        sessions::device_send::ConfirmedSender,
    },
};

/// Which branch a blob takes, decided by [`ProfileInbox::route_of`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    /// The blob names a contact's account: the rules of `first_message.rs`.
    Contact,
    /// The blob names the own account: the branch of this module.
    Own,
}

impl ProfileInbox<'_> {
    /// The branch `claimed` takes (module documentation).
    ///
    /// # Errors
    /// [`ReceiveError::OwnKeyForeignClaim`] for the own identity key under
    /// another claim; [`ReceiveError::Records`] and [`ReceiveError::Core`] when
    /// the keys of `account` cannot be derived.
    pub(super) fn route_of(
        account: &Account,
        claimed: &ClaimedSender,
    ) -> Result<Route, ReceiveError> {
        if OwnAccount::of_account(account)?.is(&claimed.account_id) {
            return Ok(Route::Own);
        }
        if claimed.identity_key == *account.keys()?.identity_public_key() {
            return Err(ReceiveError::OwnKeyForeignClaim);
        }
        Ok(Route::Contact)
    }

    /// A message of a sibling that is not session-starting, on the record its
    /// first message made.
    pub(super) fn open_own_established(
        &self,
        inbox: &Inbox,
        account: &Account,
        blob: &[u8],
        (claimed, source): (&ClaimedSender, BlobSource),
    ) -> Result<(Received, Option<Held>), Failure> {
        let holder = self
            .profile
            .own_holder(claimed.device_id)?
            .ok_or_else(|| self.unkept_refusal())?;
        let sender = SessionPeer::new(account.keys()?, &holder).map_err(CoreError::from)?;
        // A test hook: another handle may commit a revocation in this gap.
        before_commit(None);
        let opened = self
            .profile
            .transact_with::<_, ReceiveError>(|transaction| {
                self.ensure_own_holder(&holder)?;
                Ok(inbox.open_established(
                    account,
                    blob,
                    &sender,
                    &mut SessionRows::new(transaction),
                    source,
                )?)
            })
            .map_err(|error| Failure::InboxIntact(contention(error)))?;
        let standing = self.profile.lists_fetched.confirm(&holder);
        Ok(self.received_with_grant(opened, &holder, standing))
    }

    /// A session-starting message of a sibling: decrypt, observe the attached
    /// own list, bind to the holder of the kept list, commit.
    pub(super) fn open_own_first_message(
        &self,
        inbox: &mut Inbox,
        account: &Account,
        blob: &[u8],
        claimed: &ClaimedSender,
    ) -> Result<(Received, Option<Held>), Failure> {
        let provisional = self.profile.own_holder(claimed.device_id)?;
        let (bound, holder) = self.with_pending_first_message(
            inbox,
            account,
            blob,
            provisional.as_ref(),
            |pending| {
                let own_keys = account.keys()?;
                // What the attached list teaches is stored before the bind and
                // stays stored when the message is refused (point 6.8).
                self.profile.observe_received_own_list(
                    &self.profile.account_id,
                    own_keys,
                    pending.device_list(),
                )?;
                let holder = self
                    .profile
                    .own_holder(claimed.device_id)?
                    .ok_or_else(|| self.unkept_refusal())?;
                let peer = SessionPeer::new(own_keys, &holder).map_err(CoreError::from)?;
                let bound = pending
                    .bind(&peer)
                    .map_err(|error| self.bind_refusal(error))?;
                Ok((bound, holder))
            },
        )?;
        let outcome =
            self.commit_first_message(inbox, &CommitScope::Own { holder: &holder }, bound)?;
        let standing = self.profile.lists_fetched.confirm(&holder);
        Ok(self.received_with_grant(outcome, &holder, standing))
    }

    /// What a message of the sibling `holder` came to, and the grant its batch
    /// carried when it passes steps 1 to 4 of the keep rule (`devices/grants/gate.rs`, row G5).
    /// The record is never promoted and the message outcome never depends on the
    /// grant.
    fn received_with_grant(
        &self,
        mut opened: OpenOutcome,
        holder: &RemoteDevice,
        standing: Option<ConfirmedSender>,
    ) -> (Received, Option<Held>) {
        let held = opened
            .take_own_grant_batch()
            .and_then(|batch| self.profile.hold_own_grant(batch, holder).ok());
        (Received::without_grant(opened, standing), held)
    }

    /// Whether a learning fetch could change an answer of this device: its own
    /// key is not revoked in the own lists (the adoption refuses a removed
    /// device, so the fetch would teach nothing). An error reads as no.
    fn may_learn(&self) -> bool {
        self.profile
            .device()
            .auth_key()
            .public_key()
            .is_ok_and(|key| matches!(self.profile.own_key_revoked(&key), Ok(false)))
    }

    /// The refusal for a claimed id the held own list gives to no usable
    /// holder: the one the receiver answers with a learning fetch
    /// ([`ReceiveError::OwnHolderNotKept`]), or [`ReceiveError::NoActiveHolder`]
    /// for a device that cannot learn.
    fn unkept_refusal(&self) -> ReceiveError {
        if self.may_learn() {
            ReceiveError::OwnHolderNotKept
        } else {
            ReceiveError::NoActiveHolder
        }
    }

    /// The refusal of a failed bind: a binding that does not verify under the
    /// held holder may mean that the sender is a key the held list does not
    /// know under a reused id ([`ReceiveError::OwnHolderNotKept`]); every other
    /// error is returned as it is.
    fn bind_refusal(&self, error: CoreError) -> ReceiveError {
        match error {
            CoreError::Binding(BindingError::Invalid) if self.may_learn() => {
                ReceiveError::OwnHolderNotKept
            }
            other => ReceiveError::from(other),
        }
    }

    /// Asks for the holder again: `holder` must still be the holder of its id
    /// in the own lists. Called inside the transaction that stores a message, so
    /// a revocation committed since the read is seen by the write.
    ///
    /// # Errors
    /// [`ReceiveError::NoActiveHolder`] when it is not.
    pub(super) fn ensure_own_holder(&self, holder: &RemoteDevice) -> Result<(), ReceiveError> {
        match self.profile.own_holder(holder.device_id())? {
            Some(current) if current == *holder => Ok(()),
            _ => Err(ReceiveError::NoActiveHolder),
        }
    }
}
