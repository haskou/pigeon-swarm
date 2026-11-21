// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of the new device (ADR 0025 section 2.8.5): everything it received
//! and made goes, in one place, for every reason.
//!
//! Received: the seed, the grants, the temporary session and the plaintext it
//! holds. Made: the profile, the root key, the permanent device key and the
//! registered mailbox keys, which live in the [`DeviceDraft`](super::DeviceDraft)
//! and are erased by its `erase`. The open invitation, if any, is withdrawn at
//! the node.

use pigeon_new_device::{InvitationPort, NewDeviceDraft as _, ProvisioningPort as _};

use super::{
    NewDeviceLinking, Stage,
    ports::{PORT, PortInvitation},
};
use crate::port::LinkingConnector;

/// Why the new device wiped what it received and made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipeReason {
    /// The 12 minutes after the acceptance passed ([`NEW_DEVICE_WAIT`](super::NEW_DEVICE_WAIT)).
    Deadline,
    /// A verified higher `DeviceList` lists the device's key as revoked.
    Revoked,
    /// The user cancelled.
    Cancelled,
    /// The reply would have gone later than
    /// [`REPLY_DEADLINE`](super::REPLY_DEADLINE) after the acceptance.
    ReplyTooLate,
    /// R3: the existing device that provisioned this one is no longer the
    /// active holder of its id in the account's `DeviceList`.
    InitiatorNotActive,
    /// The local user said the safety numbers differ.
    NumbersDiffer,
}

impl<C: LinkingConnector> NewDeviceLinking<C> {
    /// Wipes everything the linking holds and ends it. Idempotent.
    pub(super) async fn wipe(&mut self, reason: WipeReason) {
        tracing::info!(?reason, "the new device wipes the linking");
        match std::mem::replace(&mut self.stage, Stage::Over) {
            Stage::Inviting { invitation, .. } => close_quietly(invitation).await,
            Stage::Accepted(mut held) => {
                if let Some(draft) = held.draft.as_mut() {
                    draft.erase();
                }
                PORT.end_session(&mut held.provisioning);
                // Dropping `held` wipes the seed and the grants.
            }
            Stage::Waiting(mut waiting) => waiting.erase(),
            Stage::Over => {}
        }
    }
}

/// Ends an invitation after a provisioning was accepted (N7) and ignores a
/// refusal; `DENIED` ("the node no longer holds it") already counts as done.
pub(super) async fn complete_quietly<C: LinkingConnector>(invitation: PortInvitation<C>) {
    if let Err(error) = InvitationPort::complete(invitation).await {
        tracing::warn!(%error, "the linking invitation could not be withdrawn at the node");
    }
}

/// Withdraws an invitation at the node and ignores a refusal: the node's own
/// expiry removes what a failed close leaves (ADR 0025 section 2.6.3).
pub(super) async fn close_quietly<C: LinkingConnector>(invitation: PortInvitation<C>) {
    if let Err(error) = InvitationPort::cancel(invitation).await {
        tracing::warn!(%error, "the linking invitation could not be withdrawn at the node");
    }
}
