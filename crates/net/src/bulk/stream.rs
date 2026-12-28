// SPDX-License-Identifier: AGPL-3.0-only
//! One bulk stream with the places it holds.

use std::{
    fmt, io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use libp2p::{
    PeerId, StreamProtocol,
    futures::{AsyncRead, AsyncWrite},
    swarm::{ConnectionId, Stream},
};

use super::{
    inbound::{Accepted, Half},
    outbound::OutboundPlace,
};
use crate::blocks::BlockStream;

/// A negotiated bulk stream with its places.
///
/// - Inbound: dropping it gives the places back. It ends when its consumer
///   reports no finished unit ([`BulkStream::progress`]) for a whole stall
///   timeout; reads and writes then give [`io::ErrorKind::TimedOut`], and
///   [`io::ErrorKind::ConnectionAborted`] after the end of its connection.
/// - Outbound: dropped before the other end sent a byte, it keeps its place for
///   one stall timeout, because the other end may still hold it unread. After
///   the end of its connection it never waits: a read gives what the transport
///   still has, then the end or [`io::ErrorKind::ConnectionAborted`].
///
/// The other end may see a dropped stream as a normal end, also in the middle
/// of an answer, so a protocol has to state the length of what it sends.
pub struct BulkStream {
    peer: PeerId,
    connection_id: ConnectionId,
    protocol: StreamProtocol,
    side: Side,
}

/// Who opened a stream, with what that end holds of it.
pub(super) enum Side {
    /// The remote end; the handler can take the stream back.
    Inbound(Arc<Accepted>),
    /// This end; the stream belongs to its consumer alone, and the handler tells
    /// its place of the end of the connection.
    Outbound(Stream, OutboundPlace),
}

impl BulkStream {
    pub(super) const fn new(
        peer: PeerId,
        connection_id: ConnectionId,
        protocol: StreamProtocol,
        side: Side,
    ) -> Self {
        Self {
            peer,
            connection_id,
            protocol,
            side,
        }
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

    /// The protocol the stream was negotiated for.
    #[must_use]
    pub const fn protocol(&self) -> &StreamProtocol {
        &self.protocol
    }

    /// Reports finished work: the stall timeout starts again. Bytes alone are no
    /// progress, so a peer cannot hold a place with single bytes. The block
    /// protocol reports the first whole request of a stream, then finished blocks
    /// in steps of at least 64 KiB. An outbound stream has no stall timeout, and
    /// this changes nothing there.
    pub fn progress(&self) {
        if let Side::Inbound(accepted) = &self.side {
            accepted.progress();
        }
    }

    /// Runs one step of a write, a flush or a close.
    fn poll_write_half<T>(
        &mut self,
        cx: &mut Context<'_>,
        step: impl FnOnce(Pin<&mut Stream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match &mut self.side {
            Side::Inbound(accepted) => accepted.poll(Half::Write, cx, step),
            Side::Outbound(stream, place) => {
                place.poll(Half::Write, cx, |cx| step(Pin::new(stream), cx))
            }
        }
    }
}

impl fmt::Debug for BulkStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BulkStream")
            .field("peer", &self.peer)
            .field("connection_id", &self.connection_id)
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

impl BlockStream for BulkStream {
    fn progress(&self) {
        // The inherent method, which comes before the one of the trait.
        Self::progress(self);
    }
}

impl AsyncRead for BulkStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.side {
            Side::Inbound(accepted) => {
                accepted.poll(Half::Read, cx, |stream, cx| stream.poll_read(cx, buf))
            }
            Side::Outbound(stream, place) => {
                let read = place.poll(Half::Read, cx, |cx| Pin::new(stream).poll_read(cx, buf));
                let read = ready!(read)?;
                // The end of a stream is no answer: a full node ends it too.
                if read > 0 {
                    place.release();
                }
                Poll::Ready(Ok(read))
            }
        }
    }
}

impl AsyncWrite for BulkStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_half(cx, |stream, cx| stream.poll_write(cx, buf))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_half(cx, Stream::poll_flush)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_write_half(cx, Stream::poll_close)
    }
}
