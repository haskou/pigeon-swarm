// SPDX-License-Identifier: AGPL-3.0-only
//! The status of a pending rotation, as a UI shows it (ADR 0025 rows W6 and
//! W8): public, with no key, no mailbox id, no contact and no record. The
//! parent module fills it for the registration of a mailbox, and
//! `messenger::pacing` for the messages that tell of its grant.

use crate::identifiers::NetworkId;

/// Why a rotation is pending: how its last attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "why a rotation waits: a caller shows each cause, a cause added later must break the match"
)]
pub enum RotationRetryCause {
    /// The node answered `QUOTA_EXCEEDED`: the commit bound of the mailbox, or
    /// a full node, which the device cannot tell apart.
    QuotaExceeded,
    /// The node could not be reached, or gave no answer that says whether it
    /// took the new write key.
    NoAnswer,
    /// The node answered and did not take the new write key.
    Refused,
    /// A node took the new write key, and a contact or another device of this
    /// account that is still to be told of the grant had no turn yet, whatever
    /// the reason, a failure of this device included. This device tells them one
    /// by one and goes on while the app is open; until then their messages take a
    /// slower way.
    GrantMessages,
    /// This device could not read or write its own data.
    LocalFailure,
}

/// A rotation that waits for its next attempt, as a UI shows it: its new write
/// key is not accepted by a node yet, or not everybody who is to be told of it
/// had a turn. It leaves the status when it no longer waits. It carries no key, no mailbox id
/// and no record: only the network, why, and how often it failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRotation {
    pub(super) network: NetworkId,
    pub(super) cause: RotationRetryCause,
    pub(super) failed_attempts: u32,
}

impl PendingRotation {
    /// A pending rotation as a front end shows it: the network, why, and how
    /// often it failed. [`Messenger::rotation_status`] is the one source of the
    /// real ones; a front end builds a value to show or to test what it makes of
    /// one. No sdk call takes a `PendingRotation` as input, so a built value
    /// grants nothing and holds no key and no mailbox id.
    ///
    /// [`Messenger::rotation_status`]: crate::messenger::Messenger::rotation_status
    #[must_use]
    pub const fn new(network: NetworkId, cause: RotationRetryCause, failed_attempts: u32) -> Self {
        Self {
            network,
            cause,
            failed_attempts,
        }
    }

    /// The network of the mailbox that is being rotated.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// How the last failed attempt ended.
    #[must_use]
    pub const fn cause(&self) -> RotationRetryCause {
        self.cause
    }

    /// How many attempts of the step it waits for failed in a row: 1 after the
    /// first. The messages count from 1 again for each new grant.
    #[must_use]
    pub const fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }
}
