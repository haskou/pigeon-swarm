// SPDX-License-Identifier: AGPL-3.0-only
//! The existing device's side of device linking (ADR 0025 sections 2.7 and 2.8; flow F06 part 2):
//! the checks E1 to E8, the send of E9 and the one pending-linking state.
//!
//! [`ExistingDevice`] owns the two things that live between calls (memory only, gone with a
//! restart): the temporary accounts it already provisioned (E7) and the pending linking (section
//! 2.8.4). The steps are typed so that none can be skipped:
//! 1. [`ExistingDevice::offer`]: E1 to E7 on the text of a code, giving a [`LinkingOffer`] that
//!    shows the check code;
//! 2. the user compares it: [`LinkingOffer::confirm_typed`] or
//!    [`LinkingOffer::confirm_displayed_match`] gives a [`ConfirmedOffer`](super::ConfirmedOffer)
//!    (E8); the password gate is not here: `send` takes the `UserAuthorization` that
//!    `Profile::authorize` makes (spec section 3.2, step 2);
//! 3. [`ExistingDevice::send`]: E9, which seals the provisioning to the verified target, puts it at
//!    the node of E2 and starts the pending linking.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};
use pigeon_platform::monotonic::SuspendCountingClock;

use self::put_retry::PUT_RETRY_INTERVAL;
use super::{
    offer::{LinkingOffer, fetch_offer},
    pending::PendingLinking,
    sent_accounts::SentAccounts,
};
use crate::{linking::LinkingError, port::LinkingConnector};

/// What a sent provisioning carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "a plain report of five counters, worded and compared field by field"
)]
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
        // suppression-site rule pins the statement (owner, node kind and digest).
        #[expect(
            clippy::disallowed_methods,
            reason = "one of the three product starts of the suspend-counting clock (ADR 0025 section 2.8.4, value LV10)"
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
    /// The offer is sent only after one of the two confirmations of E8 (spec
    /// section 3.2, step 2); the front end asks the comparison question with
    /// the check code of the offer before it confirms it.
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
    ) -> Result<LinkingOffer<C::Node>, LinkingError> {
        self.refuse_while_pending()?;
        fetch_offer(connector, code_text, self.clock.as_ref(), &mut self.sent).await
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
mod send;
mod step_four;

pub use accept::{AcceptedReply, ReplyEvent};
pub use route::{InboxOutcome, MessageSender};
pub use step_four::{LinkedDevice, OfferedListing, StepFour, StepFourError};

#[cfg(test)]
pub(in crate::linking) mod tests;
