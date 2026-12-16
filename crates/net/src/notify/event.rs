// SPDX-License-Identifier: AGPL-3.0-only
//! What the notify behaviour tells its owner (ADR 0036 section 5, "The stream
//! layer"): a negotiated stream with the connection it runs on, or why one was
//! not made.

use std::fmt;

use libp2p::{
    Multiaddr, PeerId,
    swarm::{ConnectionId, Stream},
};
use pigeon_proto::mailbox_v1::notify::NotifyKind;

use super::slots::NotifySlot;

/// A negotiated notify stream, before a byte of it is read or written, with the
/// connection it runs on. The connection id and the remote address are what
/// the caps of the node count by (a client `PeerId` may hold several
/// connections, ADR 0018 section 3.2).
///
/// The stream and the share it holds of its connection's one place live and
/// die together: the stream is reachable only as a borrow of this value
/// ([`NotifyStream::stream_mut`]), and no method gives the stream or the share
/// out alone, so the connection stays full for as long as any byte of the
/// stream can still move.
pub struct NotifyStream {
    kind: NotifyKind,
    peer: PeerId,
    connection_id: ConnectionId,
    remote_addr: Multiaddr,
    stream: Stream,
    /// Held only to be dropped with the stream.
    _slot: NotifySlot,
}

impl NotifyStream {
    pub(super) const fn new(
        kind: NotifyKind,
        peer: PeerId,
        connection_id: ConnectionId,
        remote_addr: Multiaddr,
        stream: Stream,
        slot: NotifySlot,
    ) -> Self {
        Self {
            kind,
            peer,
            connection_id,
            remote_addr,
            stream,
            _slot: slot,
        }
    }

    /// The protocol the stream was negotiated for.
    #[must_use]
    pub const fn kind(&self) -> NotifyKind {
        self.kind
    }

    /// The peer of the connection.
    #[must_use]
    pub const fn peer(&self) -> PeerId {
        self.peer
    }

    /// The connection the stream runs on.
    #[must_use]
    pub const fn connection_id(&self) -> ConnectionId {
        self.connection_id
    }

    /// The address of the remote end of the connection, as the swarm knew it
    /// when the stream was negotiated.
    #[must_use]
    pub const fn remote_addr(&self) -> &Multiaddr {
        &self.remote_addr
    }

    /// The stream, to read and write, for as long as this value is borrowed.
    pub const fn stream_mut(&mut self) -> &mut Stream {
        &mut self.stream
    }

    /// The stream with its share of the connection given back, so that a test
    /// can make the second stream of a connection that only the other end's
    /// count refuses.
    #[cfg(test)]
    pub(super) fn into_stream_freeing_the_place(self) -> Stream {
        self.stream
    }
}

impl fmt::Debug for NotifyStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NotifyStream")
            .field("kind", &self.kind)
            .field("peer", &self.peer)
            .field("connection_id", &self.connection_id)
            .field("remote_addr", &self.remote_addr)
            .finish_non_exhaustive()
    }
}

/// Why a stream the client asked for was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenFailure {
    /// The connection holds its one notify stream already; nothing was sent.
    ConnectionFull,
    /// The remote end does not serve the protocol (ADR 0036 section 2.4: the
    /// client does not ask again on this connection).
    Unsupported,
    /// The negotiation did not finish in time.
    TimedOut,
    /// The stream could not be negotiated for another reason.
    Failed,
}

/// An event of the notify behaviour.
#[derive(Debug)]
pub enum NotifyEvent {
    /// The remote end opened a stream, and the connection had room for it.
    Inbound(NotifyStream),
    /// A stream the client asked for is negotiated.
    Opened(NotifyStream),
    /// The remote end opened a stream on a connection that holds its one
    /// stream already: the stream was dropped before a byte of it was read.
    SecondStream {
        /// The peer of the connection.
        peer: PeerId,
        /// The connection the stream was opened on.
        connection_id: ConnectionId,
        /// The address of the remote end of the connection.
        remote_addr: Multiaddr,
        /// The protocol the dropped stream had negotiated.
        kind: NotifyKind,
    },
    /// A stream the client asked for was not made.
    OpenFailed {
        /// The peer of the connection.
        peer: PeerId,
        /// The connection the stream was asked for on.
        connection_id: ConnectionId,
        /// The protocol asked for.
        kind: NotifyKind,
        /// Why it was not made.
        failure: OpenFailure,
    },
}
