// SPDX-License-Identifier: AGPL-3.0-only
//! The proof of work of the node `PeerId` on the wire (ADR 0034 sections 2.4 and
//! 2.5): the check of the remote `PeerId` before any stream, the 9-byte exchange
//! on `/pigeon/node-proof/1`, the class of each connection and the deadline.
//! The puzzle and its check are `pigeon_crypto::node_pow`; this module only
//! reads, writes and decides.
//!
//! - [`codec`]: the 10-byte read cap and the half-closing write;
//! - [`peer_key`]: the 38-byte `PeerId` form and the point check;
//! - [`exchange`]: the two ends of one exchange on an open stream;
//! - [`class`]: the pure class state of one connection;
//! - [`upgrade`] and [`handler`]: the connection handler that gates the streams of
//!   the other behaviours by the class;
//! - [`behaviour`]: the behaviour that builds those handlers and keeps the class.

pub mod behaviour;
pub mod class;
pub mod codec;
pub mod exchange;
pub mod handler;
pub mod peer_key;
pub mod upgrade;

pub use behaviour::{GateEvent, NodeProofGate};
pub use class::ConnectionClass;
