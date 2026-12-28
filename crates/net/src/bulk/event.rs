// SPDX-License-Identifier: AGPL-3.0-only
//! What the bulk behaviour tells its owner.

use libp2p::{PeerId, StreamProtocol, swarm::ConnectionId};

use super::stream::BulkStream;

/// Why a stream that the owner asked for was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFailure {
    /// The connection runs through a relay; nothing was sent.
    Relayed,
    /// Every outbound place of the connection is taken; nothing was sent.
    ConnectionFull,
    /// The remote end does not serve the protocol.
    Unsupported,
    /// The negotiation did not finish in time.
    TimedOut,
    /// The stream could not be negotiated for another reason.
    Failed,
}

/// An event of the bulk behaviour.
#[derive(Debug)]
pub enum BulkEvent {
    /// A stream of the remote end was accepted: it holds its places, and its
    /// stall timeout runs from now.
    Inbound(BulkStream),
    /// A stream of a protocol that never waits found no place
    /// ([`BulkBehaviour::telling_when_full`](super::BulkBehaviour::telling_when_full)).
    /// It holds none and is there to be refused. Its stall timeout runs from now.
    Full(BulkStream),
    /// A stream that the owner asked for is negotiated. The remote end may
    /// still hold it unread.
    Opened(BulkStream),
    /// A stream that the owner asked for was not made.
    OpenFailed {
        /// The peer of the connection.
        peer: PeerId,
        /// The connection the stream was asked for on.
        connection_id: ConnectionId,
        /// The protocol asked for.
        protocol: StreamProtocol,
        /// Why it was not made.
        failure: OpenFailure,
    },
}
