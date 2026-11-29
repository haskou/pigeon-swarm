// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of the new device (ADR 0025 section 2.8.5): everything it received
//! and made goes, in one place, for every reason.
//!
//! Received: the seed, the grants, the temporary session and the plaintext it
//! holds. Made: the profile, the root key, the permanent device key and the
//! registered mailbox keys, which live in the draft and are erased by its
//! `erase`. The open invitation, if any, is withdrawn at the node.

use super::{Machine, Stage};
use crate::{
    draft::NewDeviceDraft,
    invitation::InvitationPort,
    provisioning::{AcceptRounds, ProvisioningPort},
};

/// Why the new device wiped what it received and made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipeReason {
    /// The 12 minutes after the acceptance passed
    /// ([`NEW_DEVICE_WAIT`](crate::timers::NEW_DEVICE_WAIT)).
    Deadline,
    /// A verified higher `DeviceList` lists the device's key as revoked.
    Revoked,
    /// The user cancelled.
    Cancelled,
    /// The reply would have gone later than
    /// [`REPLY_DEADLINE`](crate::timers::REPLY_DEADLINE) after the acceptance.
    ReplyTooLate,
    /// R3: the existing device that provisioned this one is no longer the
    /// active holder of its id in the account's `DeviceList`.
    InitiatorNotActive,
    /// The local user said the account numbers differ.
    NumbersDiffer,
}

/// What a cancel did to the invitation at the node: the answer the user is
/// told, so a code that may still be live is never reported as gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawal {
    /// The node confirmed the withdraw, or no longer held the invitation
    /// (`DENIED`): the code does not work.
    Confirmed,
    /// No invitation was open: it was withdrawn at the acceptance, or the
    /// linking was over already.
    NothingOpen,
    /// The node did not confirm the withdraw (the cause is logged): the code
    /// may still work until the invitation's own expiry (spec section 3.8.5,
    /// lifetime table, row "Invitation": 2 minutes; section 3.2 step 1).
    Unconfirmed,
}

impl<I, A, X, P, D> Machine<I, A, X, P, D>
where
    I: InvitationPort,
    A: AcceptRounds<P>,
    D: NewDeviceDraft,
    P: Send + Sync,
{
    /// Wipes everything the linking holds and ends it. Idempotent. Returns
    /// what the withdraw of an open invitation did.
    pub(super) async fn wipe<Dr>(&mut self, reason: WipeReason) -> Withdrawal
    where
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        tracing::info!(?reason, "the new device wipes the linking");
        match std::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Inviting { invitation, .. } => return withdraw(invitation).await,
            Stage::Accepted(mut held) => {
                if let Some(draft) = held.draft.as_mut() {
                    draft.erase();
                }
                self.port.end_session(&mut held.provisioning);
                // Dropping `held` wipes the seed and the grants.
            }
            Stage::Waiting(mut waiting) => self.erase_waiting::<Dr>(&mut waiting),
            Stage::Over => {}
        }
        Withdrawal::NothingOpen
    }

    /// Erases what the device made and ends the session; the rest drops with
    /// the value.
    pub(super) fn erase_waiting<Dr>(&self, waiting: &mut super::Waiting<P, D>)
    where
        Dr: ?Sized,
        X: ProvisioningPort<P, Dr>,
    {
        waiting.draft.erase();
        self.port.end_session(&mut waiting.provisioning);
    }
}

/// Ends an invitation after a provisioning was accepted (N7) and ignores a
/// refusal; `DENIED` ("the node no longer holds it") already counts as done.
pub(super) async fn complete_quietly<I: InvitationPort>(invitation: I) {
    if let Err(error) = invitation.complete().await {
        tracing::warn!(
            error = &error as &dyn std::error::Error,
            "the linking invitation could not be withdrawn at the node"
        );
    }
}

/// Withdraws an invitation at the node and reports what the node did. A
/// refusal is not an error here: the node's own expiry removes what a failed
/// close leaves (ADR 0025 section 2.6.3), and the caller tells the user.
pub(super) async fn withdraw<I: InvitationPort>(invitation: I) -> Withdrawal {
    match invitation.cancel().await {
        Ok(()) => Withdrawal::Confirmed,
        Err(error) => {
            tracing::warn!(
                error = &error as &dyn std::error::Error,
                "the linking invitation could not be withdrawn at the node"
            );
            Withdrawal::Unconfirmed
        }
    }
}
