// SPDX-License-Identifier: AGPL-3.0-only
//! A message that names the own account: a sibling device of this account. The
//! route is step 1 of the decrypt-then-bind list (spec section 3.11.3; ADR 0011
//! section 2.6); the own lists follow the merge list (spec section 3.10.4).
//!
//! **The route** is `pigeon_core::inbox::route::route`, which runs once per blob,
//! right after the envelope is peeked and before anything is read, decrypted or
//! built: the own account takes this branch, the own key under another claim is
//! refused with [`ReceiveError::OwnKeyForeignClaim`] (no notice: the claim is
//! unsigned), anything else is a contact's message. This module maps its
//! refusals and reads whether a learning fetch could change an answer.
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
//! attached to a message (ADR 0027 section 2.1). The attached `IdentityDoc`
//! is neither verified nor stored: the keys of the own account come from the
//! seed. The commit asks for the holder again inside its transaction, so a
//! revocation committed between the bind and the commit refuses the message and
//! stores no session.
//!
//! **The grant.** A message of a sibling carries one own-device grant batch
//! (spec section 3.8.11). Once the message is accepted, the grant gate (`devices/grants/gate.rs`)
//! reads it ([`Profile::hold_own_grant`]); the open hands out what passes as a
//! held grant and the receiver keeps it. The record the message came on, `0x01`
//! or `0x02`, is never promoted by it, and the message outcome never depends on
//! the grant.

use super::{
    Failure, ProfileInbox, ReceiveError,
    store::{CommitScope, before_commit},
};
use crate::profile::{
    VerifiedListFetch,
    devices::grants::{gate::Held, receive::Received},
};
use pigeon_core::{
    account::Account,
    error::CoreError,
    inbox::{
        ClaimedSender, Inbox, OpenOutcome,
        route::{OwnRefusal, RouteError, failed_bind, unkept_holder},
    },
    payload::BlobSource,
    send::fetched_lists::ConfirmedSender,
};
use pigeon_crypto::{identity_records::device_list::RemoteDevice, session::peer::SessionPeer};

impl From<RouteError> for ReceiveError {
    fn from(error: RouteError) -> Self {
        match error {
            RouteError::OwnKeyForeignClaim => Self::OwnKeyForeignClaim,
            RouteError::OwnKeys(error) => Self::Core(error),
        }
    }
}

impl From<OwnRefusal> for ReceiveError {
    fn from(refusal: OwnRefusal) -> Self {
        match refusal {
            OwnRefusal::HolderNotKept => Self::OwnHolderNotKept,
            OwnRefusal::NoActiveHolder => Self::NoActiveHolder,
        }
    }
}

impl ProfileInbox<'_> {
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
        // A test hook: another handle may commit a revocation in this gap.
        before_commit(None);
        let (opened, standing) = self.open_established_with(
            inbox,
            (account, blob, source),
            (&holder, account.keys()?),
            || self.ensure_own_holder(&holder),
        )?;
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
    /// carried when it passes the checks of row G5 (spec section 3.2.1;
    /// `devices/grants/gate.rs`).
    /// The record is never promoted and the message outcome never depends on the
    /// grant.
    fn received_with_grant(
        &self,
        mut opened: OpenOutcome,
        holder: &RemoteDevice,
        standing: Option<ConfirmedSender<VerifiedListFetch>>,
    ) -> (Received, Option<Held>) {
        let held = opened
            .take_own_grant_batch()
            .and_then(|batch| self.profile.hold_own_grant(batch, holder));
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
    /// for a device that cannot learn (`pigeon_core::inbox::route`).
    fn unkept_refusal(&self) -> ReceiveError {
        unkept_holder(self.may_learn()).into()
    }

    /// The refusal of a failed bind (`pigeon_core::inbox::route::failed_bind`);
    /// every error that is not one of the own branch is returned as it is.
    fn bind_refusal(&self, error: CoreError) -> ReceiveError {
        failed_bind(&error, self.may_learn()).map_or_else(|| ReceiveError::from(error), Into::into)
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
