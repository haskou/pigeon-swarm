// SPDX-License-Identifier: AGPL-3.0-only
//! The new device's whole linking after the invitation (ADR 0025 sections 2.8.3 to 2.8.5): accept
//! the provisioning (N1 to N6), wait for the local confirmation of the account number, send the one
//! reply after R3 and wait for the `DeviceList` to list the device. The invitation is withdrawn at
//! the acceptance (N7). [`NewDeviceLinking`] wraps [`pigeon_new_device::Machine`], which has no
//! store, platform or file-system edge (ADR 0004 section 12), in the SDK's types and implements its
//! ports.
//!
//! The wait is a hard cap of [`NEW_DEVICE_WAIT`] on the suspend-counting monotonic clock from the
//! acceptance; nothing moves it. A verified higher list that revokes the device's key, the user's
//! cancel, the deadline, a reply later than [`REPLY_DEADLINE`] and a failed R3 each wipe everything
//! received and made (the seed, the grants, the session and, through [`DeviceDraft::erase`], the
//! profile and every key). Nothing here touches the disk: the profile and keys live in memory
//! behind [`DeviceDrafter`] until the caller activates the device; a restart ends the wait. Further
//! reasoning: ADR 0025 section 2.15.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

mod account_number;
mod draft;
mod listing;
mod ports;
mod refusal;
mod reply_step;
mod wait;

use std::sync::Arc;

use pigeon_crypto::{
    clock::{Clock, Timer},
    local_protection::MonotonicClock,
};
use pigeon_new_device::Machine;
pub use pigeon_new_device::{
    LISTING_FETCH_INTERVAL, LinkingState, NEW_DEVICE_WAIT, REPLY_DEADLINE, ReplyOutcome, Watch,
    WipeReason, Withdrawal,
};
use pigeon_platform::timer::TokioTimer;

pub(super) use self::ports::sdk_error;
use self::ports::{PORT, PortInvitation, SdkProvisioning, SdkRounds};
pub use self::{
    draft::{
        DeviceDraft, DeviceDrafter, DraftError, DraftMailboxes, NodeAddresses, ProvisionedSeed,
    },
    listing::FreshDeviceList,
    refusal::{NotSent, RefusalOutcome},
    wait::{Linked, WaitEnd, WaitStep},
};
use super::{Invitation, receive::AcceptedProvisioning};
use crate::{
    linking::LinkingError,
    linking_code::{CheckCode, LinkingCode},
    port::LinkingConnector,
};

/// Cancels a linking from another task. Cloneable; cancelling twice is the same
/// as once.
#[derive(Clone, Default)]
pub struct CancelHandle(pigeon_new_device::CancelHandle);

impl CancelHandle {
    /// Asks the linking to wipe itself at its next step; wakes a wait that is
    /// sleeping between two fetches.
    pub fn cancel(&self) {
        self.0.cancel();
    }

    #[cfg(test)]
    fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }
}

/// The state machine of `pigeon-new-device` over the SDK's implementations of
/// its ports.
type SdkMachine<C> =
    Machine<PortInvitation<C>, SdkRounds, SdkProvisioning, AcceptedProvisioning, draft::SdkDraft>;

/// The linking of one new device, from the invitation to the listing.
pub struct NewDeviceLinking<C: LinkingConnector> {
    machine: SdkMachine<C>,
    /// The timer of the pauses and the bounds of this linking, shared with the
    /// machine; liveness only, every deadline is read on `monotonic` (ADR 0004
    /// section 4).
    timer: Arc<dyn Timer>,
}

impl<C: LinkingConnector> NewDeviceLinking<C> {
    /// Publishes an invitation (N0) and starts a linking over it. `clock` is
    /// the wall clock of the records and timestamps; `monotonic` times the
    /// wait (production passes `SuspendCountingClock`, so a suspend counts).
    ///
    /// # Errors
    ///
    /// Those of [`Invitation::publish`].
    pub async fn publish(
        connector: C,
        candidates: &[String],
        clock: Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Result<Self, LinkingError> {
        let timer: Arc<dyn Timer> = Arc::new(TokioTimer);
        let invitation = PortInvitation::new(
            Invitation::publish(connector, candidates, Arc::clone(&clock))
                .await?
                .with_timer(Arc::clone(&timer)),
        );
        Ok(Self {
            machine: Machine::new(PORT, invitation, clock, monotonic, Arc::clone(&timer)),
            timer,
        })
    }

    /// Where the linking is.
    #[must_use]
    pub const fn state(&self) -> LinkingState {
        self.machine.state()
    }

    /// Whether the seed, the grants or the temporary session of the account
    /// are still held. False once the linking is over.
    #[must_use]
    pub const fn holds_secrets(&self) -> bool {
        self.machine.holds_secrets()
    }

    /// How many grants the accepted provisioning carries; zero when none is
    /// held.
    #[must_use]
    pub fn carried_grant_count(&self) -> usize {
        self.machine.carried_grant_count()
    }

    /// The code to show while the invitation is in its two minutes.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] after the acceptance; those of
    /// [`Invitation::code`].
    pub fn code(&self) -> Result<&LinkingCode, LinkingError> {
        self.machine.code().map_err(sdk_error)
    }

    /// The check code to show beside the code (ADR 0025 section 10 step 1: the
    /// new device computes it from its own bundle): the check code of the bundle
    /// the node accepted, the same 80 bits the existing device computes from the
    /// bundle it fetched and verified ([`LinkingOffer::check_code`](crate::linking::LinkingOffer::check_code)).
    /// Shown exactly while [`Self::code`] is; after [`Watch::Restarted`] it is
    /// the check code of the new code.
    ///
    /// # Errors
    ///
    /// As [`Self::code`].
    pub fn check_code(&self) -> Result<CheckCode, LinkingError> {
        self.machine.check_code().map_err(sdk_error)
    }

    /// The provisioning accepted and not yet answered; the number to show is
    /// [`NewDeviceLinking::account_number`], not one derived from this.
    #[must_use]
    pub fn accepted(&self) -> Option<&AcceptedProvisioning> {
        self.machine.accepted()
    }

    /// The handle that cancels the linking from another task, also while
    /// [`NewDeviceLinking::wait`] runs.
    #[must_use]
    pub fn cancel_handle(&self) -> CancelHandle {
        CancelHandle(self.machine.cancel_handle())
    }

    /// Reads the temporary queue once and runs N1 to N6 on what it finds.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] outside the invitation; those of
    /// [`Invitation::poll`].
    pub async fn poll(&mut self) -> Result<Watch, LinkingError> {
        self.machine.poll().await.map_err(sdk_error)
    }

    /// Records that the local user confirmed that the account numbers match
    /// (spec section 3.2 step 3). Until then no reply is sent.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when no provisioning is accepted.
    pub fn confirm_account_number(&mut self) -> Result<(), LinkingError> {
        self.machine.confirm_account_number().map_err(sdk_error)
    }

    /// The user gave up: everything received and made is wiped, the invitation
    /// is withdrawn if it is still open. A new invitation is made only when the
    /// user asks for one. The result says whether the node confirmed the
    /// withdraw: when it did not, the code may still work until it expires.
    pub async fn cancel(&mut self) -> Withdrawal {
        self.machine.cancel().await
    }

    /// Wipes the linking if its hard cap passed, or if the reply is still
    /// unsent and would now be later than [`REPLY_DEADLINE`] after the
    /// acceptance. Returns the reason when it did. The caller's timer calls this while the
    /// user has not confirmed yet.
    pub async fn expire_if_due(&mut self) -> Option<WipeReason> {
        self.machine.expire_if_due().await
    }
}

#[cfg(test)]
mod tests;
