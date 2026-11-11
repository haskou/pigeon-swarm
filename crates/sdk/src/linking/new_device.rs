// SPDX-License-Identifier: AGPL-3.0-only
//! The new device's whole linking after the invitation (ADR 0025 sections 2.8.3
//! to 2.8.5; card PS-696): accept the provisioning (N1 to N6), wait for the
//! local confirmation of the safety number, send the one reply after R3, and
//! wait for the account's `DeviceList` to list the device. The invitation is
//! withdrawn at the node at the acceptance (N7).
//!
//! [`NewDeviceLinking`] is one state machine over a published
//! [`Invitation`](super::Invitation):
//!
//! ```text
//! Inviting --poll--> Accepted --send_reply--> Waiting --wait--> Linked
//!     \                  \                        \
//!      `-----------------`------------------------`--> wiped (Over)
//! ```
//!
//! - **Inviting**: [`NewDeviceLinking::poll`] reads the temporary queue, runs
//!   N1 to N6 and confirms the blobs it judged (ADR 0025 section 2.8.3). The
//!   first accepted provisioning withdraws the invitation at the node (N7: no
//!   other blob can arrive then) and starts the clock of the wait (`accepted_at`).
//! - **Accepted**: the provisioning is held in memory; [`NewDeviceLinking::account_number`]
//!   is the number to show and [`NewDeviceLinking::confirm_safety_number`] records the
//!   local user's confirmation. Only then does [`NewDeviceLinking::send_reply`] act: it fetches the
//!   `DeviceList` (R3), makes the keys of the new device, registers its
//!   mailboxes and sends the one reply. If the user says the numbers differ,
//!   [`NewDeviceLinking::numbers_differ`] sends the reply of kind "refused"
//!   once and wipes (`refusal.rs`).
//! - **Waiting**: [`NewDeviceLinking::wait`] fetches the `DeviceList` every
//!   [`LISTING_FETCH_INTERVAL`] from another node each time, until the list
//!   lists this device as active ([`WaitEnd::Linked`]) or the wait is wiped.
//!
//! The wait is a hard cap of [`NEW_DEVICE_WAIT`] on the suspend-counting
//! monotonic clock, counted from the acceptance. Nothing moves it: not a fetch
//! that is slow, not a listing that arrives after it. A verified higher list
//! that lists the device's key as revoked, the user's cancel, the deadline, a
//! reply that would go later than [`REPLY_DEADLINE`] after the acceptance, and
//! a failed R3 each wipe everything the device received and made: the seed, the
//! grants, the temporary session and, through [`DeviceDraft::erase`], the
//! profile, the root key, the device key and the mailbox keys. The linking then
//! reads [`LinkingState::Over`]; a new invitation is made only when the user
//! asks for one.
//!
//! Nothing here touches the disk: the profile and the keys are behind
//! [`DeviceDrafter`] and live in memory until the caller activates the device
//! from [`Linked`]. A restart of the app drops this value, which is the end of
//! the wait.

mod draft;
mod listing;
mod refusal;
mod reply_step;
mod rotation;
mod safety_number;
mod wait;
mod wipe;

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::Clock, identity::IdentityPublicKey, local_protection::MonotonicClock};

pub use self::{
    draft::{DeviceDraft, DeviceDrafter, DraftError, NodeAddresses, ProvisionedSeed},
    listing::FreshDeviceList,
    refusal::{NotSent, RefusalOutcome},
    reply_step::ReplyOutcome,
    wait::{CancelHandle, Linked, WaitEnd, WaitStep},
    wipe::WipeReason,
};
use super::{
    Invitation, LinkingError, PollOutcome,
    receive::{AcceptedProvisioning, ProvisioningRounds, RoundOutcome},
};
use crate::{linking_code::LinkingCode, port::LinkingConnector};

/// How long the new device waits for the `DeviceList` that lists it, counted
/// from the acceptance of the provisioning on the suspend-counting monotonic
/// clock: 12 minutes (ADR 0025 section 2.8.5, value LV12, decided by the user
/// on 2026-10-28). A hard cap.
pub const NEW_DEVICE_WAIT: Duration = Duration::from_mins(12);

/// The latest a reply may still be sent after the acceptance: 10 minutes,
/// the time the existing device waits for it (ADR 0025 section 2.8.5; value
/// LV10 of section 2.8.4). A reply that would go later is not sent.
pub const REPLY_DEADLINE: Duration = Duration::from_mins(10);

/// How often the wait fetches the `DeviceList`: 10 seconds (ADR 0025 section
/// 2.8.5).
pub const LISTING_FETCH_INTERVAL: Duration = Duration::from_secs(10);

/// Where a linking of the new device is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkingState {
    /// The invitation is published and the code may be shown.
    Inviting,
    /// A provisioning was accepted; the reply is not sent yet.
    Accepted,
    /// The reply was sent; the device waits for its listing.
    Waiting,
    /// Linked, wiped or cancelled. Nothing is held.
    Over,
}

/// What one read of the temporary queue did to the linking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Watch {
    /// Nothing decided yet.
    Waiting,
    /// The node lost the binding and a new invitation was published: show
    /// [`NewDeviceLinking::code`] again and tell the user.
    Restarted,
    /// The grace of the invitation is over; everything is wiped.
    Expired,
    /// Two different accounts answered (N6): the invitation is closed and
    /// nothing was accepted.
    AnotherDeviceAnswered,
    /// A provisioning was accepted and the invitation is withdrawn at the node
    /// (N7); the clock of the wait started.
    Accepted,
    /// The user cancelled: the invitation is withdrawn and everything is
    /// wiped.
    Cancelled,
}

/// What the new device holds between the acceptance and the reply.
struct Held {
    temporary_identity_key: IdentityPublicKey,
    provisioning: AcceptedProvisioning,
    accepted_at: Duration,
    confirmed: bool,
    draft: Option<Box<dyn DeviceDraft>>,
    /// The sealed reply when the put failed, so a retry sends the same message
    /// (a session seals once).
    unsent: Option<Vec<u8>>,
}

#[allow(
    clippy::large_enum_variant,
    reason = "one value per linking, moved a few times in its life; boxing the invitation would only add an indirection"
)]
enum Stage<C: LinkingConnector> {
    Inviting {
        invitation: Invitation<C>,
        rounds: ProvisioningRounds,
    },
    Accepted(Box<Held>),
    Waiting(Box<wait::Waiting>),
    Over,
}

/// The linking of one new device, from the invitation to the listing.
pub struct NewDeviceLinking<C: LinkingConnector> {
    clock: Arc<dyn Clock>,
    monotonic: Arc<dyn MonotonicClock>,
    cancel: CancelHandle,
    stage: Stage<C>,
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
        let invitation = Invitation::publish(connector, candidates, Arc::clone(&clock)).await?;
        Ok(Self {
            clock,
            monotonic,
            cancel: CancelHandle::default(),
            stage: Stage::Inviting {
                invitation,
                rounds: ProvisioningRounds::default(),
            },
        })
    }

    /// Where the linking is.
    #[must_use]
    pub const fn state(&self) -> LinkingState {
        match self.stage {
            Stage::Inviting { .. } => LinkingState::Inviting,
            Stage::Accepted(_) => LinkingState::Accepted,
            Stage::Waiting(_) => LinkingState::Waiting,
            Stage::Over => LinkingState::Over,
        }
    }

    /// Whether the seed, the grants or the temporary session of the account
    /// are still held. False once the linking is over.
    #[must_use]
    pub const fn holds_secrets(&self) -> bool {
        matches!(self.stage, Stage::Accepted(_) | Stage::Waiting(_))
    }

    /// How many grants the accepted provisioning carries; zero when none is
    /// held.
    #[must_use]
    pub fn carried_grant_count(&self) -> usize {
        match &self.stage {
            Stage::Accepted(held) => held.provisioning.grants().len(),
            Stage::Waiting(waiting) => waiting.carried_grant_count(),
            _ => 0,
        }
    }

    /// The code to show while the invitation is in its two minutes.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] after the acceptance; those of
    /// [`Invitation::code`].
    pub fn code(&self) -> Result<&LinkingCode, LinkingError> {
        match &self.stage {
            Stage::Inviting { invitation, .. } => invitation.code(),
            _ => Err(LinkingError::NewDeviceOutOfOrder),
        }
    }

    /// The provisioning accepted and not yet answered; the number to show is
    /// [`NewDeviceLinking::account_number`], not one derived from this.
    #[must_use]
    pub fn accepted(&self) -> Option<&AcceptedProvisioning> {
        match &self.stage {
            Stage::Accepted(held) => Some(&held.provisioning),
            _ => None,
        }
    }

    /// The handle that cancels the linking from another task, also while
    /// [`NewDeviceLinking::wait`] runs.
    #[must_use]
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }

    /// Reads the temporary queue once and runs N1 to N6 on what it finds.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] outside the invitation; those of
    /// [`Invitation::poll`].
    pub async fn poll(&mut self) -> Result<Watch, LinkingError> {
        let Stage::Inviting {
            mut invitation,
            mut rounds,
        } = std::mem::replace(&mut self.stage, Stage::Over)
        else {
            return Err(LinkingError::NewDeviceOutOfOrder);
        };
        if self.cancel.is_cancelled() {
            self.stage = Stage::Inviting { invitation, rounds };
            self.wipe(WipeReason::Cancelled).await;
            return Ok(Watch::Cancelled);
        }
        let round = match invitation.poll_round().await {
            Ok(round) => round,
            Err(error) => {
                // A read that failed leaves the invitation as it was; one that
                // ended it (a failed restart) is over.
                if !matches!(error, LinkingError::Ended) && invitation.identity().is_ok() {
                    self.stage = Stage::Inviting { invitation, rounds };
                }
                return Err(error);
            }
        };
        let (blobs, names) = match round.outcome {
            PollOutcome::Restarted => {
                self.stage = Stage::Inviting {
                    invitation,
                    rounds: ProvisioningRounds::default(),
                };
                return Ok(Watch::Restarted);
            }
            PollOutcome::Expired => return Ok(Watch::Expired),
            PollOutcome::Blobs(blobs) => (blobs, round.names),
            PollOutcome::Empty => (Vec::new(), round.names),
        };
        if self.cancel.is_cancelled() {
            self.stage = Stage::Inviting { invitation, rounds };
            self.wipe(WipeReason::Cancelled).await;
            return Ok(Watch::Cancelled);
        }
        let outcome = rounds.add_round(invitation.identity()?, &self.clock, &blobs, round.full)?;
        match outcome {
            RoundOutcome::Waiting => {
                // The invitation stays open: delete the judged blobs so the
                // next read pages past them (ADR 0025 section 2.8.3, "The
                // confirm"). A cancelled or failed round never gets here: the
                // cancel is checked before the judging, which takes no await.
                let confirmed = invitation.confirm(&names).await;
                // A failed confirm keeps what was judged: the blobs come back,
                // are not judged again, and are confirmed again.
                self.stage = Stage::Inviting { invitation, rounds };
                confirmed?;
                Ok(Watch::Waiting)
            }
            RoundOutcome::AnotherDeviceAnswered => {
                close_quietly(invitation).await;
                Ok(Watch::AnotherDeviceAnswered)
            }
            RoundOutcome::Accepted(provisioning) => {
                let temporary_identity_key = *invitation.identity()?.identity_public_key();
                // N7: the invitation is withdrawn now, so the code is no longer
                // usable at the node while the user compares the account numbers
                // (ADR 0025 section 2.8.3). A refused close is only logged; the
                // node's own expiry removes what it leaves.
                complete_quietly(invitation).await;
                self.stage = Stage::Accepted(Box::new(Held {
                    temporary_identity_key,
                    provisioning: *provisioning,
                    accepted_at: self.monotonic.now(),
                    confirmed: false,
                    draft: None,
                    unsent: None,
                }));
                Ok(Watch::Accepted)
            }
        }
    }

    /// Records that the local user confirmed that the account numbers match
    /// (spec section 3.2 step 3). Until then no reply is sent.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when no provisioning is accepted.
    pub fn confirm_safety_number(&mut self) -> Result<(), LinkingError> {
        match &mut self.stage {
            Stage::Accepted(held) => {
                held.confirmed = true;
                Ok(())
            }
            _ => Err(LinkingError::NewDeviceOutOfOrder),
        }
    }

    /// The user gave up: everything received and made is wiped, the invitation
    /// is withdrawn if it is still open. A new invitation is made only when the
    /// user asks for one.
    pub async fn cancel(&mut self) {
        self.wipe(WipeReason::Cancelled).await;
    }

    /// Wipes the linking if its hard cap passed, or if the reply is still
    /// unsent and would now be later than [`REPLY_DEADLINE`] after the
    /// acceptance. Returns the reason when it did. The caller's timer calls this while the
    /// user has not confirmed yet.
    pub async fn expire_if_due(&mut self) -> Option<WipeReason> {
        let (accepted_at, reply_pending) = match &self.stage {
            Stage::Accepted(held) => (held.accepted_at, true),
            Stage::Waiting(waiting) => (waiting.accepted_at(), false),
            _ => return None,
        };
        let elapsed = self.elapsed_since(accepted_at);
        let reason = if elapsed >= NEW_DEVICE_WAIT {
            WipeReason::Deadline
        } else if reply_pending && reply_step::reply_is_late(elapsed) {
            // The reply can no longer be sent in time: nothing is gained by
            // keeping the seed until the cap.
            WipeReason::ReplyTooLate
        } else {
            return None;
        };
        self.wipe(reason).await;
        Some(reason)
    }

    /// The time since `start` on the monotonic clock; a clock that reads
    /// before `start` counts as no time passed.
    fn elapsed_since(&self, start: Duration) -> Duration {
        self.monotonic.now().saturating_sub(start)
    }

    /// What the steps of a reply need, cloned out of the linking.
    fn reply_context(&self) -> ReplyContext {
        ReplyContext {
            clock: Arc::clone(&self.clock),
            monotonic: Arc::clone(&self.monotonic),
            cancel: self.cancel.clone(),
        }
    }
}

/// What the steps of a reply need from the linking: the clocks and the cancel
/// flag, cloned out of it.
///
/// The steps hold this, not `&NewDeviceLinking`, across their awaits. With the
/// real connector the linking holds a connection that is `Send` but not
/// `Sync`, and a shared borrow of the linking would make the future of
/// [`NewDeviceLinking::send_reply`] not `Send`, so a client could not run it
/// in `tokio::spawn` (PS-711; the integration test
/// `the_linked_device_is_activated_into_a_profile_with_the_keys_it_registered`
/// spawns it with the real connector).
struct ReplyContext {
    clock: Arc<dyn Clock>,
    monotonic: Arc<dyn MonotonicClock>,
    cancel: CancelHandle,
}

impl ReplyContext {
    /// The time since `start` on the monotonic clock; a clock that reads
    /// before `start` counts as no time passed.
    fn elapsed_since(&self, start: Duration) -> Duration {
        self.monotonic.now().saturating_sub(start)
    }
}

/// Ends an invitation after a provisioning was accepted (N7) and ignores a
/// refusal; `DENIED` ("the node no longer holds it") already counts as done.
async fn complete_quietly<C: LinkingConnector>(invitation: Invitation<C>) {
    if let Err(error) = invitation.complete().await {
        tracing::warn!(%error, "the linking invitation could not be withdrawn at the node");
    }
}

/// Withdraws an invitation at the node and ignores a refusal: the node's own
/// expiry removes what a failed close leaves (ADR 0025 section 2.6.3).
async fn close_quietly<C: LinkingConnector>(invitation: Invitation<C>) {
    if let Err(error) = invitation.cancel().await {
        tracing::warn!(%error, "the linking invitation could not be withdrawn at the node");
    }
}

#[cfg(test)]
mod tests;
