// SPDX-License-Identifier: AGPL-3.0-only
//! The new device's whole linking after the invitation (ADR 0025 sections 2.8.3
//! to 2.8.5): accept the provisioning (N1 to N6), wait for the local
//! confirmation of the account number, send the one reply after R3, and wait for
//! the account's `DeviceList` to list the device. The invitation is withdrawn at
//! the node at the acceptance (N7).
//!
//! [`Machine`] is one state machine over a published invitation:
//!
//! ```text
//! Inviting --poll--> Accepted --send_reply--> Waiting --wait--> Linked
//!     \                  \                        \
//!      `-----------------`------------------------`--> wiped (Over)
//! ```
//!
//! - **Inviting**: [`Machine::poll`] reads the temporary queue, runs N1 to N6
//!   and confirms the blobs it judged (ADR 0025 section 2.8.3). The first
//!   accepted provisioning withdraws the invitation at the node (N7: no other
//!   blob can arrive then) and starts the clock of the wait (`accepted_at`).
//! - **Accepted**: the provisioning is held in memory; [`Machine::accepted`]
//!   lends it for the number to show and [`Machine::confirm_account_number`]
//!   records the local user's confirmation. Only then does
//!   [`Machine::send_reply`] act: it fetches the `DeviceList` (R3), makes the
//!   keys of the new device, registers its mailboxes and sends the one reply.
//!   If the user says the numbers differ, [`Machine::numbers_differ`] sends the
//!   reply of kind "refused" once and wipes (`refusal.rs`).
//! - **Waiting**: [`Machine::wait`] fetches the `DeviceList` every
//!   [`LISTING_FETCH_INTERVAL`](crate::timers::LISTING_FETCH_INTERVAL) from another
//!   node each time, until the list
//!   lists this device as active ([`WaitEnd::Linked`]) or the wait is wiped.
//!
//! The wait is a hard cap of [`NEW_DEVICE_WAIT`] on the suspend-counting
//! monotonic clock, counted from the acceptance. Nothing moves it: not a fetch
//! that is slow, not a listing that arrives after it. A verified higher list
//! that lists the device's key as revoked, the user's cancel, the deadline, a
//! reply that would go later than [`REPLY_DEADLINE`](crate::timers::REPLY_DEADLINE) after the acceptance, and
//! a failed R3 each wipe everything the device received and made: the seed, the
//! grants, the temporary session and, through [`NewDeviceDraft::erase`], the
//! profile, the root key, the device key and the mailbox keys. The linking then
//! reads [`LinkingState::Over`]; a new invitation is made only when the user
//! asks for one.
//!
//! Nothing here touches the disk: the profile and the keys are behind the
//! drafter port and live in memory until the caller activates the device from
//! [`Linked`]. A restart of the app drops this value, which is the end of the
//! wait. The machine holds the provisioning, the draft, the invitation and the
//! rounds only as the opaque values `P`, `D`, `I` and `A` of the ports of this
//! crate, so it can read no seed and no key.
#![deny(clippy::wildcard_enum_match_arm)] // state table (spec 3.2.1): list every variant, no `_`

mod listing;
mod refusal;
mod reply_context;
mod reply_step;
mod wait;
mod wipe;

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::Clock, identity::IdentityPublicKey, local_protection::MonotonicClock};

pub use self::{
    listing::fetch_verified,
    refusal::{NotSent, RefusalOutcome},
    reply_context::ReplyContext,
    reply_step::{
        PutOutcome, ReplyOutcome,
        register_retry::{RegisterOutcome, register_reply_mailboxes},
    },
    wait::{Linked, WaitEnd, WaitStep, Waiting},
    wipe::{WipeReason, Withdrawal},
};
use crate::{
    cancel::CancelHandle,
    draft::NewDeviceDraft,
    error::LinkingError,
    invitation::{InvitationPort, PollOutcome},
    provisioning::{AcceptRounds, ProvisioningPort, Round},
    timers::NEW_DEVICE_WAIT,
};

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
    /// The node lost the binding and a new invitation was published: show the
    /// code again and tell the user.
    Restarted,
    /// The grace of the invitation is over; everything is wiped.
    Expired,
    /// Two different accounts answered (N6): the invitation is closed and
    /// nothing was accepted.
    AnotherDeviceAnswered,
    /// A provisioning was accepted and the invitation is withdrawn at the node
    /// (N7); the clock of the wait started.
    Accepted,
    /// The user cancelled: everything is wiped and the invitation is withdrawn,
    /// as far as [`Withdrawal`] says.
    Cancelled(Withdrawal),
}

/// What the new device holds between the acceptance and the reply. `P` is the
/// accepted provisioning and `D` the draft; both are held by value and never
/// read here except through the ports.
///
/// A secret holder through `P` and `D`: no `Clone`, `Debug`, `Display` or
/// `Serialize`.
pub struct Held<P, D> {
    /// The public key of the temporary identity the reply is sealed for.
    pub temporary_identity_key: IdentityPublicKey,
    /// The accepted provisioning.
    pub provisioning: P,
    /// When the provisioning was accepted, on the monotonic clock.
    pub accepted_at: Duration,
    /// Whether the local user confirmed the account number.
    pub confirmed: bool,
    /// The draft, once the keys of the new device are made.
    pub draft: Option<D>,
    /// The sealed reply when the put failed, so a retry sends the same message
    /// (a session seals once).
    pub unsent: Option<Vec<u8>>,
}

#[allow(
    clippy::large_enum_variant,
    reason = "one value per linking, moved a few times in its life; boxing the invitation would only add an indirection"
)]
enum Stage<I, A, P, D> {
    Inviting { invitation: I, rounds: A },
    Accepted(Box<Held<P, D>>),
    Waiting(Box<Waiting<P, D>>),
    Over,
}

/// The linking of one new device, from the invitation to the listing, over the
/// ports of this crate: `I` the invitation, `A` the rounds of N1 to N6, `X` the
/// provisioning port, `P` the accepted provisioning and `D` the draft.
///
/// A secret holder through its parts: no `Clone`, `Debug`, `Display` or
/// `Serialize`.
pub struct Machine<I, A, X, P, D> {
    clock: Arc<dyn Clock>,
    monotonic: Arc<dyn MonotonicClock>,
    cancel: CancelHandle,
    port: X,
    stage: Stage<I, A, P, D>,
}

impl<I, A, X, P, D> Machine<I, A, X, P, D>
where
    I: InvitationPort,
    A: AcceptRounds<P>,
    D: NewDeviceDraft,
    P: Send + Sync,
{
    /// Starts a linking over a published `invitation`. `clock` is the wall clock
    /// of the records and timestamps; `monotonic` times the wait (production
    /// passes the suspend-counting clock, so a suspend counts).
    pub fn new(
        port: X,
        invitation: I,
        clock: Arc<dyn Clock>,
        monotonic: Arc<dyn MonotonicClock>,
    ) -> Self {
        Self {
            clock,
            monotonic,
            cancel: CancelHandle::default(),
            port,
            stage: Stage::Inviting {
                invitation,
                rounds: A::default(),
            },
        }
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
    pub fn carried_grant_count<Dr>(&self) -> usize
    where
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        match &self.stage {
            Stage::Accepted(held) => self.port.carried_grant_count(&held.provisioning),
            Stage::Waiting(waiting) => self.port.carried_grant_count(&waiting.provisioning),
            Stage::Inviting { .. } | Stage::Over => 0,
        }
    }

    /// The code to show while the invitation is in its two minutes.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] after the acceptance; those of
    /// [`InvitationPort::code`].
    pub fn code(&self) -> Result<&I::Code, LinkingError> {
        match &self.stage {
            Stage::Inviting { invitation, .. } => invitation.code(),
            Stage::Accepted(_) | Stage::Waiting(_) | Stage::Over => {
                Err(LinkingError::NewDeviceOutOfOrder)
            }
        }
    }

    /// The check code to show beside the code, while the invitation is in its
    /// two minutes.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] after the acceptance; those of
    /// [`InvitationPort::check_code`].
    pub fn check_code(&self) -> Result<I::CheckCode, LinkingError> {
        match &self.stage {
            Stage::Inviting { invitation, .. } => invitation.check_code(),
            Stage::Accepted(_) | Stage::Waiting(_) | Stage::Over => {
                Err(LinkingError::NewDeviceOutOfOrder)
            }
        }
    }

    /// The provisioning accepted and not yet answered: `Some` only while the
    /// linking is accepted and the reply is not sent.
    #[must_use]
    pub fn accepted(&self) -> Option<&P> {
        match &self.stage {
            Stage::Accepted(held) => Some(&held.provisioning),
            Stage::Inviting { .. } | Stage::Waiting(_) | Stage::Over => None,
        }
    }

    /// The handle that cancels the linking from another task, also while
    /// [`Machine::wait`] runs.
    #[must_use]
    pub fn cancel_handle(&self) -> CancelHandle {
        self.cancel.clone()
    }

    /// Reads the temporary queue once and runs N1 to N6 on what it finds.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] outside the invitation; those of
    /// [`InvitationPort::poll_round`].
    pub async fn poll<Dr>(&mut self) -> Result<Watch, LinkingError>
    where
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        // The invitation stays in its stage across every await: a poll future
        // that is dropped (a timeout, a select, an aborted task) leaves it for
        // `cancel` to withdraw, and is never the reason a code stays live
        // without a word.
        let Stage::Inviting { invitation, rounds } = &mut self.stage else {
            return Err(LinkingError::NewDeviceOutOfOrder);
        };
        if self.cancel.is_cancelled() {
            return Ok(self.cancelled::<Dr>().await);
        }
        let round = match invitation.poll_round().await {
            Ok(round) => round,
            Err(error) => {
                // A read that failed leaves the invitation as it was; one that
                // ended it (a failed restart) is over.
                if matches!(error, LinkingError::Ended) || invitation.identity().is_err() {
                    self.stage = Stage::Over;
                }
                return Err(error);
            }
        };
        let (blobs, names) = match round.outcome {
            PollOutcome::Restarted => {
                // The new invitation is withdrawn, not shown, when the user
                // cancelled while the read ran.
                if self.cancel.is_cancelled() {
                    return Ok(self.cancelled::<Dr>().await);
                }
                *rounds = A::default();
                return Ok(Watch::Restarted);
            }
            PollOutcome::Expired => {
                self.stage = Stage::Over;
                return Ok(Watch::Expired);
            }
            PollOutcome::Blobs(blobs) => (blobs, round.names),
            PollOutcome::Empty => (Vec::new(), round.names),
        };
        if self.cancel.is_cancelled() {
            return Ok(self.cancelled::<Dr>().await);
        }
        let outcome = rounds.add_round(invitation.identity()?, &self.clock, &blobs, round.full)?;
        match outcome {
            Round::Waiting => {
                // The invitation stays open: delete the judged blobs so the
                // next read pages past them (ADR 0025 section 2.8.3, "The
                // confirm"). A cancelled or failed round never gets here: the
                // cancel is checked before the judging, which takes no await.
                // A failed confirm keeps what was judged: the blobs come back,
                // are not judged again, and are confirmed again.
                invitation.confirm(&names).await?;
                Ok(Watch::Waiting)
            }
            Round::AnotherDeviceAnswered => {
                let invitation = self.take_open_invitation()?;
                // Nothing was accepted; a refused close only leaves the code to
                // the node's own expiry, and the answer is a different one.
                let _ = wipe::withdraw(invitation).await;
                Ok(Watch::AnotherDeviceAnswered)
            }
            Round::Accepted(provisioning) => {
                let temporary_identity_key = *invitation.identity()?.identity_public_key();
                let invitation = self.take_open_invitation()?;
                // N7: the invitation is withdrawn now, so the code is no longer
                // usable at the node while the user compares the account numbers
                // (ADR 0025 section 2.8.3). A refused close is only logged; the
                // node's own expiry removes what it leaves.
                wipe::complete_quietly(invitation).await;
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

    /// The invitation, out of its stage, which is then over.
    fn take_open_invitation(&mut self) -> Result<I, LinkingError> {
        match std::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Inviting { invitation, .. } => Ok(invitation),
            stage @ (Stage::Accepted(_) | Stage::Waiting(_) | Stage::Over) => {
                self.stage = stage;
                Err(LinkingError::NewDeviceOutOfOrder)
            }
        }
    }

    /// The user cancelled while the invitation was open: wipes, and says what
    /// the withdraw did.
    async fn cancelled<Dr>(&mut self) -> Watch
    where
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        Watch::Cancelled(self.wipe::<Dr>(WipeReason::Cancelled).await)
    }

    /// Records that the local user confirmed that the account numbers match
    /// (spec section 3.2 step 3). Until then no reply is sent.
    ///
    /// # Errors
    ///
    /// [`LinkingError::NewDeviceOutOfOrder`] when no provisioning is accepted.
    pub fn confirm_account_number(&mut self) -> Result<(), LinkingError> {
        match &mut self.stage {
            Stage::Accepted(held) => {
                held.confirmed = true;
                Ok(())
            }
            Stage::Inviting { .. } | Stage::Waiting(_) | Stage::Over => {
                Err(LinkingError::NewDeviceOutOfOrder)
            }
        }
    }

    /// The user gave up: everything received and made is wiped, the invitation
    /// is withdrawn if it is still open. A new invitation is made only when the
    /// user asks for one. The result says whether the node confirmed the
    /// withdraw; when it did not, the code may still work until it expires.
    pub async fn cancel<Dr>(&mut self) -> Withdrawal
    where
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        self.wipe::<Dr>(WipeReason::Cancelled).await
    }

    /// Wipes the linking if its hard cap passed, or if the reply is still
    /// unsent and would now be later than [`REPLY_DEADLINE`] after the
    /// acceptance. Returns the reason when it did. The caller's timer calls this
    /// while the user has not confirmed yet.
    ///
    /// [`REPLY_DEADLINE`]: crate::timers::REPLY_DEADLINE
    pub async fn expire_if_due<Dr>(&mut self) -> Option<WipeReason>
    where
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        let (accepted_at, reply_pending) = match &self.stage {
            Stage::Accepted(held) => (held.accepted_at, true),
            Stage::Waiting(waiting) => (waiting.accepted_at, false),
            Stage::Inviting { .. } | Stage::Over => return None,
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
        self.wipe::<Dr>(reason).await;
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

#[cfg(test)]
mod tests;
