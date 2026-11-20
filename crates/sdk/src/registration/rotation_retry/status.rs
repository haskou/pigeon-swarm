// SPDX-License-Identifier: AGPL-3.0-only
//! The status of a pending rotation, as a UI shows it (spec section 3.2.1, row
//! `retrying` of the own-key states): public, with no key, no mailbox id and no
//! record. The retry that fills it is the parent module.

use pigeon_proto::identity_records::NetworkId;

/// Why a rotation is pending: what the last failed `Register` was answered with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationRetryCause {
    /// The node answered `QUOTA_EXCEEDED`: the commit bound of the mailbox.
    QuotaExceeded,
    /// The node did not answer before the request timed out, or ended the stream.
    NoAnswer,
}

/// A rotation whose new write key no node has accepted yet, as a UI shows it
/// ("your devices are being updated, retrying"). It carries no key, no mailbox
/// id and no record: only the network, why, and how often it failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRotation {
    pub(super) network: NetworkId,
    pub(super) cause: RotationRetryCause,
    pub(super) failed_attempts: u32,
}

impl PendingRotation {
    /// The network of the mailbox that is being rotated.
    #[must_use]
    pub const fn network(&self) -> &NetworkId {
        &self.network
    }

    /// What the last failed attempt was answered with.
    #[must_use]
    pub const fn cause(&self) -> RotationRetryCause {
        self.cause
    }

    /// How many `Register`s of this rotation failed so far: 1 after the first
    /// refusal.
    #[must_use]
    pub const fn failed_attempts(&self) -> u32 {
        self.failed_attempts
    }
}
