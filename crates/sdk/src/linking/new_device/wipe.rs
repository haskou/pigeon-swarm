// SPDX-License-Identifier: AGPL-3.0-only
//! The wipe of the new device (ADR 0025 section 2.8.5): everything it received
//! and made goes, in one place, for every reason.
//!
//! Received: the seed, the grants, the temporary session and the plaintext it
//! holds. Made: the profile, the root key, the permanent device key and the
//! registered mailbox keys, which live in the [`DeviceDraft`](super::DeviceDraft)
//! and are erased by its `erase`. The open invitation, if any, is withdrawn at
//! the node.

use super::{NewDeviceLinking, Stage, close_quietly};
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
                held.provisioning.end_session();
                // Dropping `held` wipes the seed and the grants.
            }
            Stage::Waiting(mut waiting) => waiting.erase(),
            Stage::Over => {}
        }
    }
}
