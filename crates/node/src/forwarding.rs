// SPDX-License-Identifier: AGPL-3.0-only
//! Forwarding for two members that cannot reach each other (ADR 0040): what a node
//! decides about a path, as pure state, and [`Forwarder`], which carries the paths of
//! a running instance by it.
//!
//! [`ForwarderAdmission`] decides for the forwarder, with the connections that
//! [`Links`] knows and the bytes that [`DailyBytes`] gives out. [`TargetAdmission`]
//! decides for the node at the far end. [`PublicEnds`] and [`PrivateEnds`] are the
//! gates of the two kinds of instance for the other end of a path. The frames, the
//! limits and the streams are in `pigeon_net::forwarding`.

mod admission;
mod carrier;
mod ends;
mod links;
mod target;

pub use crate::daily_bytes::DailyBytes;
pub use admission::{ForwarderAdmission, Place};
pub use carrier::{Forwarder, ForwardingCounts, LinkSource, SecondHop};
pub use ends::{PrivateEnds, PublicEnds, offers_paths};
pub use links::Links;
use pigeon_net::forwarding::ForwardingLimits;
pub use target::{Delivery, TargetAdmission};

/// What the options say about forwarding in one instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Forwarding {
    /// Whether this node forwards for others there.
    pub is_on: bool,
    /// The limits of the instance, also for a node that only uses forwarders.
    pub limits: ForwardingLimits,
}

#[cfg(test)]
mod tests;
