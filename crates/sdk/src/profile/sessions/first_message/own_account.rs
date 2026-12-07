// SPDX-License-Identifier: AGPL-3.0-only
//! A message that names the own account: a sibling device of this account (step
//! 1 of the decrypt-then-bind list, spec section 3.11.3; ADR 0011 section 2.6,
//! module notes of this file; the own lists follow the merge list, spec section
//! 3.10.4). The own key under another claim is refused with
//! [`ReceiveError::OwnKeyForeignClaim`] (no notice: the claim is unsigned). The
//! own branch never reads or stores a contact row: the holder of the claimed
//! device id is read from the own lists (`Profile::own_holder`), so a revoked,
//! standby or unknown sibling is refused and nothing is stored. The attached
//! `IdentityDoc` is neither verified nor stored (the own keys come from the
//! seed) and an attached list teaches the holder nothing (ADR 0027 section
//! 2.1); the commit asks for the holder again inside its transaction. The grant
//! of a sibling's message goes through the gate (`Profile::hold_own_grant`) and
//! never decides the outcome.

use super::{
    Failure, ProfileInbox, ReceiveError,
    store::{CommitScope, before_commit},
};
use crate::profile::{
    SpentListFetch,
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

use crate::error::CoreCause;

impl From<RouteError> for ReceiveError {
    fn from(error: RouteError) -> Self {
        match error {
            RouteError::OwnKeyForeignClaim => Self::OwnKeyForeignClaim,
            RouteError::OwnKeys(error) => Self::Core(CoreCause(error)),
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
        claimed: &ClaimedSender,
        source: BlobSource,
    ) -> Result<(Received, Option<Held>), Failure> {
        let holder = self
            .profile
            .own_holder(claimed.device_id)?
            .ok_or_else(|| self.unkept_refusal())?;
        // A test hook: another handle may commit a revocation in this gap.
        before_commit(None);
        let sender = SessionPeer::new(account.keys()?, &holder).map_err(CoreError::from)?;
        let (opened, standing) =
            self.open_established_with(inbox, account, blob, source, &sender, || {
                self.ensure_own_holder(&holder)
            })?;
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
        let outcome = self
            .commit_first_message(inbox, &CommitScope::Own { holder: &holder }, bound)?
            .outcome;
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
        standing: Option<ConfirmedSender<SpentListFetch>>,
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
            .signer()
            .public_key()
            .is_ok_and(|key| matches!(self.profile.own_key_revoked_in_kept_list(&key), Ok(false)))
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
    /// in the own lists. Called inside the transaction that stores a message,
    /// so a revocation committed since the read is seen by the write. Errors:
    /// [`ReceiveError::NoActiveHolder`] when it is not.
    pub(super) fn ensure_own_holder(&self, holder: &RemoteDevice) -> Result<(), ReceiveError> {
        match self.profile.own_holder(holder.device_id())? {
            Some(current) if current == *holder => Ok(()),
            _ => Err(ReceiveError::NoActiveHolder),
        }
    }
}
