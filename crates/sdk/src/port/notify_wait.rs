// SPDX-License-Identifier: AGPL-3.0-only
//! What the notice half of the two node ports answers (ADR 0036 sections 2.3 and 2.4). The methods
//! are `subscribe_mailbox` and `next_mailbox_notice` of [`OwnMailboxNode`](super::OwnMailboxNode)
//! and `subscribe_intro` and `next_intro_notice` of [`IntroNode`](super::IntroNode): a held
//! stream on the connection of the reads says "something was stored since you last asked".
//!
//! A connection that has no such stream keeps the provided answers, [`NotifyError::Unsupported`]
//! and an ended stream, and its receiver polls. A stream carries no blob and proves nothing to
//! the client: the receiver reads with the unchanged requests of the port after each notice.
//!
//! The subscribe is signed inside the adapter from what the caller lends for this one call: the
//! mailbox key by reference, as [`OwnMailboxNode::fetch`](super::OwnMailboxNode::fetch) gets it,
//! and the sealed [`IntroSigner`](super::IntroSigner) for the intro queue (ADR 0028 section 2.4).
//! No raw key crosses.

use crate::error::TransportError;

/// Why a subscribe did not leave the stream up (ADR 0036 section 2.4, "Subscribing").
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the wait rule of the receiver matches every way a subscribe ends: a new one has to break it"
)]
pub enum NotifyError {
    /// The node, or this connection, does not serve the protocol. The receiver does not ask again
    /// on this connection.
    #[error("the connection serves no notify stream")]
    Unsupported,
    /// The node answered status `0x01`: unknown id, removed registration or a proof that does not
    /// verify, one answer for all three.
    #[error("the node denied the notify subscribe")]
    Denied,
    /// The node answered status `0x02`: the proof verified and its notify slots are full.
    #[error("the node has no notify slot left")]
    NoCapacity,
    /// The stream could not be made or held: a failed negotiation, a stream error, no status in
    /// time or a byte outside the protocol.
    #[error("the notify stream failed")]
    Failed(#[source] TransportError),
}

/// What a held stream tells the receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the receiver matches both: a notice starts a read, an end starts the poll"
)]
pub enum NoticeEvent {
    /// Something was stored since the last notice. Any number of landings give one.
    Notice,
    /// The stream is over (it ended, a frame was outside the protocol, no frame came in 60 s or
    /// the connection closed). The next subscribe is the receiver's to attempt.
    Ended,
}
