// SPDX-License-Identifier: AGPL-3.0-only
//! Member forwarding: two nodes that cannot reach each other move blocks through
//! a third node of their network, inside a channel that it cannot open (ADR
//! 0040). The frames are in `pigeon_proto::member_forwarding`.
//! - [`ForwardingLimits`] holds every value of section 3 for one network.
//! - [`read_hop`], [`answer_hop`] and [`ask_hop`] open a hop.
//! - [`join()`] copies between the two hops at the forwarder.
//! - [`InnerEnd`] runs the channel between requester and target. What a node
//!   thinks of the other end is behind [`PathJudge`].
//! - [`ForwardedSource`] is the way to a target through its forwarders, as a
//!   source of a download. The streams to a forwarder are behind
//!   [`ForwarderHops`].
//! - [`Unreachable`], [`forwarders_named`] and [`OwnPaths`] are what a requester
//!   keeps and chooses from. [`names_a_forwarder`] is the reading of a circuit
//!   address that names a forwarder.

use libp2p::StreamProtocol;
use pigeon_proto::member_forwarding::PROTOCOL_NAME;

mod hop;
mod inner;
mod join;
mod limits;
mod path;
mod requester;
#[cfg(test)]
mod tests;

pub use hop::{HopAskError, HopReadError, answer_hop, ask_hop, read_hop};
pub use inner::{InnerEnd, InnerError, InnerStream, PathJudge};
pub use join::{JoinLimits, PathEnd, PathMeter, join};
pub use limits::{
    DAY_ENTRIES, ForwardingLimits, ForwardingLimitsError, ForwardingSettings, PATH_BUFFER_BYTES,
    PathNetwork,
};
pub use path::{ForwardedSource, ForwardedStream, ForwarderHops};
pub use requester::{
    OWN_PATHS_TO_A_TARGET, OwnPath, OwnPaths, Unreachable, forwarders_named, names_a_forwarder,
};

/// The protocol of a hop, as libp2p takes it.
#[must_use]
pub const fn protocol() -> StreamProtocol {
    StreamProtocol::new(PROTOCOL_NAME)
}
