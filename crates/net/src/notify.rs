// SPDX-License-Identifier: AGPL-3.0-only
//! The stream layer of the notify protocols, `/pigeon/mailbox-notify/1` and
//! `/pigeon/intro-notify/1` (ADR 0036), one implementation for the node and
//! the client:
//! - [`NotifyBehaviour`] negotiates the streams and counts them per
//!   connection before a byte is read ([`NotifySlot`]); every event names the
//!   connection id and the remote address ([`NotifyStream`]).
//!   `libp2p-stream` gives neither (ADR 0036 section 5).
//! - [`read_subscribe`] reads the fixed subscribe the protocol id names, within
//!   a wait the caller supplies.
//! - [`NodeFrames`] is the node's frame order with the heartbeat and answer
//!   limits ([`FrameLimits`]) as arguments.
//!
//! The wire values are in `pigeon_proto::mailbox_v1::notify`.

mod behaviour;
mod event;
mod handler;
mod node_frames;
mod slots;
mod subscribe;
#[cfg(test)]
mod tests;

pub use behaviour::{NotifyBehaviour, NotifyRole};
pub use event::{NotifyEvent, NotifyStream, OpenFailure};
pub use handler::{InboundNotify, NotifyCommand, NotifyHandler, UnknownProtocol};
#[cfg(test)]
pub(crate) use node_frames::FrameLimitsError;
pub use node_frames::{FrameLimits, NodeFrames, NodeStep};
pub use slots::NotifySlot;
pub use subscribe::read_subscribe;
