// SPDX-License-Identifier: AGPL-3.0-only
//! The `libp2p` codecs of the client-to-node protocols.
//!
//! The wire layer of both protocols (typed messages, size caps, canonical-form
//! rule) lives in `pigeon-proto` (`pigeon_proto::directory`,
//! `pigeon_proto::mailbox_v1`) and does not touch the network.
//! [`mailbox_v1`] and [`directory::codec`] carry both protocols over `libp2p`,
//! one codec for the node side and one for the client side, so that
//! `pigeon-node` and `pigeon-sdk` share one copy.
//! [`answer`] is the one sender of answers of the node, which counts the ones a
//! requester that went away cannot receive.
//! [`budget`] is the one ledger of bytes in flight that both codecs of the node
//! reserve from, [`notify`] the stream layer of the two notify protocols
//! (ADR 0036), [`bulk`] the stream layer of large transfers with its limits
//! (ADR 0009 section 2.8), [`blocks`] the block protocol that runs on such a
//! stream (ADR 0009 section 2.9), [`forwarding`] the path through a third node
//! that carries it (ADR 0040), [`relayed`] the end of a connection through a
//! circuit relay, and [`transport`] the stream limit and the windows of a node
//! connection and of a client connection (ADR 0021 section 2.14).

pub mod answer;
pub mod blocks;
pub mod budget;
pub mod bulk;
pub mod dial_filter;
pub mod directory;
pub mod forwarding;
pub mod mailbox_v1;
pub mod notify;
pub mod relayed;
pub mod transport;

#[cfg(test)]
mod test_io;
