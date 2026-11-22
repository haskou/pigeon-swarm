// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device's side of device linking (ADR 0025 sections 2.7 and
//! 2.8; flow F06 part 2): the checks E1 to E8, the send of E9, and the one
//! pending-linking state.
//!
//! [`ExistingDevice`] owns the two things that live between calls and nowhere
//! else (memory only, gone with a restart): the temporary accounts it already
//! provisioned (E7) and the pending linking (section 2.8.4). The steps are
//! typed so that a step cannot be skipped:
//!
//! 1. [`ExistingDevice::offer`]: E1 to E7 on the text of a code, giving a
//!    [`LinkingOffer`] that shows the check code;
//! 2. the user compares it: [`LinkingOffer::confirm_typed`] or
//!    [`LinkingOffer::confirm_displayed_match`] gives a [`ConfirmedOffer`] (E8;
//!    the password gate is not here: `send` takes the `UserAuthorization` that
//!    `Profile::authorize` makes, spec section 3.2, step 2);
//! 3. [`ExistingDevice::send`]: E9, which seals the provisioning to the
//!    verified target, puts it at the node of E2 and starts the pending
//!    linking.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use pigeon_platform::monotonic::SuspendCountingClock;

use self::put_retry::{PUT_RETRY_INTERVAL, put_until_stored};
use super::{
    LinkingError,
    offer::{CodeOrigin, ConfirmedOffer, LinkingOffer, check_bundle_age, fetch_offer},
    payload::CarriedGrant,
    pending::{PendingLinking, PendingParts},
    provisioning::{OwnDevice, seal_provisioning},
    publish::now_ms,
    sent_accounts::SentAccounts,
};
use crate::{
    port::{LinkingConnector, LinkingNode},
    profile::{Profile, UserAuthorization},
};

/// What a sent provisioning carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvisioningReceipt {
    /// The grants in the provisioning.
    pub grants_sent: usize,
    /// The grants that did not fit in the provisioning (the overflow, ADR 0025
    /// section 2.8.6). This version does not send them: the overflow batches
    /// of that section and their reader on the new device are not built yet.
    /// The new device reaches each of those contacts by a first message, whose
    /// answer gives the grant again (spec sections 3.2, step 4, and 3.8.11).
    pub grants_pending: usize,
    /// Every grant the provisioning is to hand over, the two together: the
    /// grants of the networks the `IdentityDoc` lists (ADR 0025 section 2.8.2).
    pub grants_total: u32,
    /// The accepted correspondents in the provisioning (ADR 0025 section
    /// 2.8.2): the new device stores them at activation.
    pub correspondents_sent: usize,
    /// The contacts the provisioning does not carry, counted once each, the sum
    /// of three kinds:
    ///
    /// - a contact whose contact record or correspondent record is damaged;
    /// - an accepted correspondent that has a trust record: a verified one, one
    ///   marked as an identity change, one whose change was acknowledged, or one
    ///   whose trust record is damaged (the Verified bit and the acceptance of a
    ///   changed account belong to the keys this device pinned; spec section
    ///   3.8.7, ADR 0025 section 2.8.2);
    /// - an accepted correspondent that did not fit in the message (its room or
    ///   its entry cap).
    ///
    /// Never silent: each of them reaches the new device only when the user
    /// accepts it there (ADR 0025 R16). The count is of contacts, not of keys:
    /// a verified or marked contact is in it with no sign of its state.
    pub correspondents_not_carried: usize,
}

/// The state of an existing device that links others: what it provisioned
/// lately and the one linking in progress.
pub struct ExistingDevice {
    clock: Arc<dyn Clock>,
    monotonic: Arc<dyn MonotonicClock>,
    sent: SentAccounts,
    pending: Option<PendingLinking>,
    /// How long a put refused as full waits before it is retried.
    put_retry_interval: Duration,
}

impl ExistingDevice {
    /// A device with nothing provisioned and nothing pending (what a restart
    /// gives). `clock` is the wall clock of the checks on dates; `monotonic`
    /// times the wait for the reply (ADR 0025 section 2.8.4, value LV10), so
    /// that a wall clock set forward or back neither ends it nor extends it.
    #[must_use]
    pub(crate) fn new(clock: Arc<dyn Clock>, monotonic: Arc<dyn MonotonicClock>) -> Self {
        Self {
            clock,
            monotonic,
            sent: SentAccounts::default(),
            pending: None,
            put_retry_interval: PUT_RETRY_INTERVAL,
        }
    }

    /// The production device: the wait for the reply is timed on
    /// [`SuspendCountingClock`], which counts the time the device is suspended,
    /// so a laptop that sleeps through the 10 minutes ends the wait (ADR 0025
    /// section 2.8.4, value LV10). The `Instant` of `std`
    /// does not count a suspend on Linux, Android, macOS and iOS and is never
    /// used for this deadline.
    #[must_use]
    pub(crate) fn with_platform_clock(clock: Arc<dyn Clock>) -> Self {
        // The `expect` sits on this one statement, not on the function: the keylint
        // suppression-site rule pins the statement (owner, node kind and digest, PS-765).
        #[expect(
            clippy::disallowed_methods,
            reason = "one of the three product starts of the suspend-counting clock (ADR 0025 section 2.8.4, value LV10, PS-765)"
        )]
        let monotonic = SuspendCountingClock::start();
        Self::new(clock, Arc::new(monotonic))
    }

    /// The suspend-counting clock this device times its waits on: the one clock
    /// of the profile. Whatever else must time something while the profile is
    /// unlocked (the own-list re-check, ADR 0027 O1) takes it from here instead
    /// of starting a second one, so there is one origin for every deadline of a
    /// profile ([`SuspendCountingClock::start`] has three reviewed call sites).
    #[must_use]
    pub(crate) fn monotonic_clock(&self) -> Arc<dyn MonotonicClock> {
        Arc::clone(&self.monotonic)
    }

    /// The linking in progress, if any and not timed out. A linking whose
    /// timeout is over is wiped here and reads as none. The number to show at
    /// step 3 is [`PendingLinking::account_number`], so it is available only
    /// through this call and only while the linking is pending.
    pub fn pending(&mut self) -> Option<&mut PendingLinking> {
        self.end_pending_at_timeout();
        self.pending.as_mut()
    }

    /// Ends the linking in progress and wipes it: the local user said the
    /// numbers differ, or cancelled.
    pub fn cancel_pending(&mut self) {
        self.pending = None;
    }

    /// E1 to E7 for the text of a code: parse, dial the node and check its peer
    /// id, fetch the bundle, check the fingerprint, the derived account and the
    /// signatures, check the age, and refuse a code already provisioned.
    ///
    /// `origin` says how the text arrived; the offer of a [`CodeOrigin::Pasted`]
    /// code is sent only after the user's yes to the check code (spec section
    /// 3.2, step 2), which the front end asks before it confirms the offer.
    ///
    /// Nothing is sent. A linking already pending is refused first, before the
    /// node is dialled ("finish or cancel the linking in progress").
    ///
    /// # Errors
    ///
    /// [`LinkingError::LinkingInProgress`] first; then the error of the first
    /// check that fails (see [`LinkingError`]).
    pub async fn offer<C: LinkingConnector>(
        &mut self,
        connector: &C,
        code_text: &str,
        origin: CodeOrigin,
    ) -> Result<LinkingOffer<C::Node>, LinkingError> {
        self.refuse_while_pending()?;
        fetch_offer(
            connector,
            code_text,
            origin,
            self.clock.as_ref(),
            &mut self.sent,
        )
        .await
    }

    /// E9: seals the provisioning to the verified target, reserves a ticket and
    /// puts the blob in the temporary queue at the node of E2, then starts the
    /// pending linking.
    ///
    /// `authorization` is the password confirmation of spec section 3.2 ("Send
    /// your account to this device?"), made by [`crate::Profile::authorize`]
    /// just before. It is spent here, before anything else is checked or sent,
    /// and it must be the one of the account and device in `own`; a call
    /// without it does not compile (spec section 3.2, step 2: the gate sits in
    /// the operation that sends the provisioning). The signing of `DeviceList`
    /// v+1 in step four ([`Self::apply_reply`]) is reachable only through the
    /// pending linking that this call starts, so one confirmation covers the
    /// whole linking.
    ///
    /// `profile` is the profile of this device (the account and device id of
    /// `own`). A device that its account removed sends nothing (ADR 0027
    /// section 2.4): right after the authorization is spent, the profile's one
    /// removed-state refusal runs, before any ticket is reserved or blob put.
    /// A device whose own key is on standby sends nothing either: its linking
    /// could never finish, because step four refuses it (A9), and no seed is
    /// sent for a linking that cannot finish (spec section 3.8.6, E7a). The
    /// refusal is the profile's one linking rule
    /// (`Profile::refuse_linking_unless_active`), on the lists the profile
    /// kept; nothing is fetched for it.
    ///
    /// The accepted correspondents of the account travel in the same
    /// provisioning. This call reads them from `profile` itself (ADR 0025
    /// section 2.8.2): no caller can add an account to the set the new device
    /// stores. A contact that is not a correspondent is never carried.
    ///
    /// `grants` are every grant the account holds (its own and the received
    /// ones). Those for a network the `IdentityDoc` of `own` does not list are
    /// dropped (the new device refuses them, N2). The others go in the
    /// provisioning in the payload's order as far as they fit; the rest, the
    /// overflow, is held in the pending state and counted in
    /// [`ProvisioningReceipt::grants_pending`]. This version does not send it:
    /// the batches through the new device's intro queue after step 4 (ADR 0025
    /// section 2.8.6, option C4) are not built yet, and it never goes by a
    /// `Put` into a mailbox of the new device (option C3 was rejected).
    ///
    /// The temporary account is remembered as provisioned before the blob is
    /// put: a put that fails after the node took the blob must not allow a
    /// second provisioning to the same code (E7).
    ///
    /// A put the node refuses as full (`QUOTA_EXCEEDED`, a code observer
    /// filled the queue; ADR 0025 R2) is repeated with the same sealed bytes
    /// and a new ticket every `PUT_RETRY_INTERVAL` (20 seconds), until it is
    /// stored or the delivery grace of the invitation is over (`put_retry.rs`).
    ///
    /// # Errors
    ///
    /// [`LinkingError::Authorization`] first, when `authorization` was made for
    /// another account or device; then [`LinkingError::ProfileOfAnotherDevice`]
    /// when `profile` is not the one of `own`, [`LinkingError::OwnDeviceRemoved`],
    /// [`LinkingError::OwnKeyStandby`] and [`LinkingError::OwnStandingUnreadable`];
    /// then
    /// [`LinkingError::LinkingInProgress`] and
    /// [`LinkingError::AlreadyProvisioned`] (the state may have changed since the
    /// offer), the age errors of E6, the errors of building the payload and of
    /// the node. The authorization is spent on every path.
    pub async fn send<N: LinkingNode>(
        &mut self,
        offer: ConfirmedOffer<N>,
        authorization: UserAuthorization,
        profile: &Profile,
        own: &OwnDevice<'_>,
        grants: Vec<CarriedGrant>,
    ) -> Result<ProvisioningReceipt, LinkingError> {
        let _spent = authorization.spend_for(own.account.account())?;
        let own_account = own.account.account().account_id()?;
        if profile.account_id() != &own_account || profile.device_id() != own.account.device_id() {
            return Err(LinkingError::ProfileOfAnotherDevice);
        }
        // The permit of the reservation below: nothing between here and that
        // send waits, so the refusal is the one immediately before it.
        let permit = profile
            .refuse_sending_when_removed()
            .map_err(LinkingError::of_standing_refusal)?;
        profile
            .refuse_linking_unless_active(&own_account, &[])
            .map_err(LinkingError::of_standing_refusal)?;
        self.refuse_while_pending()?;
        let now = self.clock.now();
        let ConfirmedOffer {
            mut node,
            bundle,
            target,
            nonce,
        } = offer;
        if self.sent.contains(bundle.temporary_id(), now) {
            return Err(LinkingError::AlreadyProvisioned);
        }
        check_bundle_age(bundle.created_at_ms(), now_ms(self.clock.as_ref())?)?;
        let carried = profile
            .carried_correspondents()
            .map_err(|error| LinkingError::OwnCorrespondentsUnreadable(Box::new(error)))?;
        // The session is built and the payload sealed before a ticket is
        // reserved, as E9 orders it: a seal error then spends no node ticket.
        let sealed = seal_provisioning(
            own,
            &target,
            &nonce,
            grants,
            carried.accounts,
            Arc::clone(&self.clock),
        )?;
        let ticket = node.reserve_linking_intro(&bundle, permit).await?;
        self.sent.record(bundle.temporary_id(), now);
        put_until_stored(
            &mut node,
            &bundle,
            ticket,
            &sealed.blob,
            profile,
            self.clock.as_ref(),
            self.put_retry_interval,
        )
        .await?;
        let receipt = ProvisioningReceipt {
            grants_sent: sealed.in_message,
            grants_pending: sealed.overflow.len(),
            grants_total: sealed.total,
            correspondents_sent: sealed.correspondents_in_message,
            correspondents_not_carried: carried.skipped + sealed.correspondents_left_out,
        };
        self.pending = Some(PendingLinking::new(PendingParts {
            own_account,
            own_device: own.account.device_id(),
            session: sealed.session,
            temporary_id: *bundle.temporary_id(),
            temporary_identity_key: *bundle.identity_public_key(),
            temporary_device_key: *bundle.device_auth_public_key(),
            sent_at: self.monotonic.now(),
            overflow: sealed.overflow,
            total_grants: sealed.total,
        }));
        Ok(receipt)
    }

    fn refuse_while_pending(&mut self) -> Result<(), LinkingError> {
        self.end_pending_at_timeout();
        if self.pending.is_some() {
            return Err(LinkingError::LinkingInProgress);
        }
        Ok(())
    }

    pub(super) fn end_pending_at_timeout(&mut self) {
        let now: Duration = self.monotonic.now();
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.is_expired_at(now))
        {
            self.pending = None;
        }
    }
}

mod accept;
mod put_retry;
mod route;
mod step_four;

pub use accept::{AcceptedReply, ReplyEvent};
pub use route::{InboxOutcome, MessageSender};
pub use step_four::{LinkedDevice, OfferedListing, StepFour, StepFourError};

#[cfg(test)]
pub(in crate::linking) mod tests;
