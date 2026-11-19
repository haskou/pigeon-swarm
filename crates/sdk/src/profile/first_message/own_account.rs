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
//! (spec section 3.8.11). Once the message is accepted, `own_grant_receive.rs`
//! reads it ([`Profile::hold_own_grant`]); the open hands out what passes as a
//! held grant and the receiver keeps it. The record the message came on, `0x01`
//! or `0x02`, is never promoted by it, and the message outcome never depends on
//! the grant.

use pigeon_core::{
    account::Account,
    error::CoreError,
    inbox::{BoundMessage, ClaimedSender, Inbox, OpenOutcome, ReceivingDevice},
    payload::BlobSource,
};
use pigeon_crypto::{
    identity_records::device_list::RemoteDevice,
    session::{binding::BindingError, peer::SessionPeer, stored::StoredSessions},
};
use pigeon_store::{
    database::Transaction,
    error::StoreError,
    private_prekeys,
    seen_base_keys::SeenBaseKeyTable,
    sessions::{SessionRows, SessionTable},
};
use std::sync::Arc;

use super::{
    Failure, ProfileInbox, ReceiveError,
    commit::{before_commit, store_fresh_state},
    contention,
};
use crate::{
    directory::OwnAccount,
    profile::{
        device_send::ConfirmedSender, grant_receive::GrantSource, grant_receive::Received,
        own_grant_receive::Held, sessions::session_commit_error,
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

/// Where a message of a sibling came from, for the grant gate: no network is
/// listed, so a grant it carries is dropped (own devices carry grants by the
/// linking provisioning, never by a message; `grant_receive.rs`, step 5).
const fn sibling_source(holder: &RemoteDevice) -> GrantSource<'_> {
    GrantSource {
        held_holder: Some(holder),
        sender: holder,
        sender_networks: &[],
    }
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
        let own_keys = account.keys()?;
        let identity = account.identity().map_err(CoreError::from)?;
        let device_key = self
            .profile
            .device()
            .auth_key()
            .public_key()
            .map_err(CoreError::from)?;
        let table = SessionTable::new(&self.profile.database);
        let held_sessions = StoredSessions::new(
            &identity,
            own_keys,
            self.profile.device_id,
            self.profile.device.registration_id(),
            &table,
            Arc::clone(&self.clock),
        );
        let seen = SeenBaseKeyTable::new(&self.profile.database);
        let receiver = ReceivingDevice::new(&identity, own_keys, device_key);
        let provisional = self.profile.own_holder(claimed.device_id)?;
        let pending = inbox.begin_first_message(
            &receiver,
            blob,
            provisional.as_ref(),
            &held_sessions,
            &seen,
        )?;
        // What the attached list teaches is stored before the bind and stays
        // stored when the message is refused (point 6.8).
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
        let outcome = self.commit_own(inbox, &holder, bound)?;
        let standing = self.profile.lists_fetched.confirm(&holder);
        Ok(self.received_with_grant(outcome, &holder, standing))
    }

    /// What a message of the sibling `holder` came to, and the grant its batch
    /// carried when it passes steps 1 to 4 of the keep rule (`own_grant_receive.rs`).
    /// The record is never promoted and the message outcome never depends on the
    /// grant.
    fn received_with_grant(
        &self,
        mut opened: OpenOutcome,
        holder: &RemoteDevice,
        standing: Option<ConfirmedSender>,
    ) -> (Received, Option<Held>) {
        let held = self
            .profile
            .hold_own_grant(opened.take_own_grant_batch(), holder);
        let received = self
            .profile
            .received(opened, &sibling_source(holder), standing);
        (received, held)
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
    fn ensure_own_holder(&self, holder: &RemoteDevice) -> Result<(), ReceiveError> {
        match self.profile.own_holder(holder.device_id())? {
            Some(current) if current == *holder => Ok(()),
            _ => Err(ReceiveError::NoActiveHolder),
        }
    }

    /// Step 6 for a message of a sibling: the session record, the base key of
    /// the state it started and the spent one-time prekey commit in one
    /// transaction that also asks for the holder (module documentation); no
    /// contact is stored.
    fn commit_own(
        &self,
        inbox: &mut Inbox,
        holder: &RemoteDevice,
        bound: BoundMessage,
    ) -> Result<OpenOutcome, Failure> {
        before_commit(bound.fresh_state().as_ref());
        let Some(id) = bound.spent_one_time_prekey() else {
            return self
                .store_own(holder, bound, |_| Ok(()))
                .map_err(Failure::InboxIntact);
        };
        // The held set of this inbox may have gone stale (another handle spent
        // the prekey): the open is refused and the inbox is rebuilt.
        if !inbox.held_prekeys().one_time_prekey_ids().contains(&id) {
            return Err(Failure::InboxStale(ReceiveError::PrekeyAlreadySpent));
        }
        let outcome = self
            .store_own_spending(holder, id, bound)
            .map_err(Failure::InboxStale)?;
        inbox.remove_spent_one_time_prekey(id);
        Ok(outcome)
    }

    /// [`ProfileInbox::store_own`] with the prekey record replaced by the set
    /// without `id`, read again with its exact sealed bytes (as `commit.rs`).
    fn store_own_spending(
        &self,
        holder: &RemoteDevice,
        id: u32,
        bound: BoundMessage,
    ) -> Result<OpenOutcome, ReceiveError> {
        let profile = self.profile;
        let (registration_id, device_id) = (profile.device.registration_id(), profile.device_id);
        let mut held = private_prekeys::load_with_seal(
            &profile.database,
            &profile.root_key,
            registration_id,
            device_id,
        )?
        .ok_or(ReceiveError::NoHeldPrekeys)?;
        if !held.prekeys.remove_one_time_prekey(id) {
            return Err(ReceiveError::PrekeyAlreadySpent);
        }
        self.store_own(holder, bound, |writes| {
            private_prekeys::replace_in(
                writes,
                &profile.root_key,
                registration_id,
                device_id,
                &held.sealed,
                &held.prekeys,
            )
        })
    }

    /// The transaction of step 6: the holder is asked for again, the base key is
    /// stored, the session record is written, then `also` runs. Any failure
    /// rolls all of it back.
    fn store_own(
        &self,
        holder: &RemoteDevice,
        bound: BoundMessage,
        also: impl FnOnce(&Transaction<'_>) -> Result<(), StoreError>,
    ) -> Result<OpenOutcome, ReceiveError> {
        let fresh_state = bound.fresh_state();
        let mut outcome = None;
        self.profile
            .transact_with::<_, ReceiveError>(|writes| {
                self.ensure_own_holder(holder)?;
                store_fresh_state(writes, fresh_state.as_ref())?;
                outcome = Some(
                    bound
                        .commit(&mut SessionRows::new(writes))
                        .map_err(session_commit_error)?,
                );
                Ok(also(writes)?)
            })
            .map_err(contention)?;
        outcome.ok_or(ReceiveError::Contended)
    }
}
