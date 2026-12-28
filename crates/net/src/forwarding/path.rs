// SPDX-License-Identifier: AGPL-3.0-only
//! The way to a target through its forwarders, as one source of a download (ADR
//! 0040 sections 2.1 and 2.9). Each stream of it is one path.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use libp2p::{
    PeerId,
    futures::{AsyncRead, AsyncWrite},
};

use pigeon_proto::member_forwarding::{HOP_PEER_BYTES, HopCode, HopFrame, HopKind, InnerProtocol};
use tokio::time::timeout;

use super::{
    hop::ask_hop,
    inner::{InnerEnd, InnerStream, PathJudge},
    limits::ForwardingLimits,
    requester::{OWN_PATHS_TO_A_TARGET, OwnPath, OwnPaths},
};
use crate::{
    blocks::{BlockSource, BlockStream},
    bulk::OpenFailure,
};

/// The streams to the forwarders.
pub trait ForwarderHops: Send + Sync {
    /// The first hop of a path.
    type Stream: BlockStream + 'static;

    /// Opens a stream for member forwarding to `forwarder`, over a direct
    /// connection that the gate of this node admitted, and dials it when there is
    /// none.
    fn open(
        &self,
        forwarder: PeerId,
    ) -> impl Future<Output = Result<Self::Stream, OpenFailure>> + Send;
}

/// The forwarders that failed for the object of one source.
type Failed = Arc<Mutex<Vec<PeerId>>>;

fn lock(failed: &Mutex<Vec<PeerId>>) -> MutexGuard<'_, Vec<PeerId>> {
    failed.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A target behind its forwarders.
///
/// A stream goes to the first forwarder that has no path of this source and that
/// did not fail for this object. A forwarder fails when it refuses, when it takes
/// too long, when the inner channel does not open, or when a path ends before it
/// delivered one whole range or a manifest, which the asking end reports as
/// [`BlockStream::progress`]. A path that delivered is no failure, and the
/// same forwarder is asked again.
///
/// [`BlockSource::open`] gives [`OpenFailure::ConnectionFull`] when a forwarder
/// is left but no place for a path, and [`OpenFailure::Unsupported`] when none is
/// left, so the download goes on with other nodes.
pub struct ForwardedSource<H, J> {
    target: PeerId,
    forwarders: Vec<PeerId>,
    hops: H,
    inner: InnerEnd,
    judge: J,
    own: OwnPaths,
    failed: Failed,
    /// For the answer to a hop frame.
    handshake: Duration,
    /// For one try, from the dial to the opening frame.
    of_a_try: Duration,
}

impl<H: ForwarderHops, J: PathJudge> ForwardedSource<H, J> {
    /// The way to `target` through `forwarders`, which are tried in this order and
    /// at most as many as `limits` has for one target.
    #[must_use]
    pub fn new(
        target: PeerId,
        mut forwarders: Vec<PeerId>,
        hops: H,
        inner: InnerEnd,
        judge: J,
        own: OwnPaths,
        limits: &ForwardingLimits,
    ) -> Self {
        forwarders.truncate(limits.forwarders_per_target());
        Self {
            target,
            forwarders,
            hops,
            inner,
            judge,
            own,
            failed: Failed::default(),
            handshake: limits.handshake(),
            of_a_try: limits.two_handshakes(),
        }
    }

    /// The first forwarder that did not fail and has a place for a path.
    fn next_forwarder(&self) -> Result<(PeerId, OwnPath), OpenFailure> {
        let failed = lock(&self.failed).clone();
        let mut left = self
            .forwarders
            .iter()
            .filter(|forwarder| !failed.contains(forwarder))
            .peekable();
        if left.peek().is_none() {
            return Err(OpenFailure::Unsupported);
        }
        left.find_map(|forwarder| Some((*forwarder, self.own.take(self.target, *forwarder)?)))
            .ok_or(OpenFailure::ConnectionFull)
    }

    /// One try with `forwarder`: both hops, then the inner channel. `None` when any of
    /// them does not open, whatever the reason: the next forwarder is the answer to all.
    async fn try_through(&self, forwarder: PeerId) -> Option<InnerStream<H::Stream>> {
        let peer: [u8; HOP_PEER_BYTES] = self.target.to_bytes().try_into().ok()?;
        let inner = InnerProtocol::Blocks;
        let request = HopFrame {
            kind: HopKind::Request,
            inner,
            peer,
        };
        let opening = async {
            let mut hop = self.hops.open(forwarder).await.ok()?;
            let answer = ask_hop(&mut hop, &request, self.handshake).await.ok()?;
            if answer != HopCode::Ok {
                return None;
            }
            let path = self.inner.request(hop, &self.target, inner, &self.judge);
            path.await.ok()
        };
        timeout(self.of_a_try, opening).await.ok().flatten()
    }
}

impl<H: ForwarderHops, J: PathJudge> BlockSource for ForwardedSource<H, J> {
    type Stream = ForwardedStream<H::Stream>;

    fn peer(&self) -> PeerId {
        self.target
    }

    /// The most paths to one target, or fewer with fewer forwarders.
    fn streams(&self) -> usize {
        self.forwarders.len().min(OWN_PATHS_TO_A_TARGET)
    }

    async fn open(&self) -> Result<Self::Stream, OpenFailure> {
        // Each turn puts one forwarder out, so it ends.
        loop {
            let (forwarder, place) = self.next_forwarder()?;
            if let Some(inner) = self.try_through(forwarder).await {
                return Ok(ForwardedStream {
                    inner,
                    forwarder,
                    failed: Arc::clone(&self.failed),
                    was_used: false,
                    has_delivered: AtomicBool::new(false),
                    _place: place,
                });
            }
            lock(&self.failed).push(forwarder);
        }
    }
}

/// One path to a target. Dropping it closes the path, and puts its forwarder out when
/// something was asked on it and no whole range or manifest came.
#[derive(Debug)]
pub struct ForwardedStream<S> {
    inner: InnerStream<S>,
    forwarder: PeerId,
    failed: Failed,
    /// Something was asked on the path. One on which nothing was asked had nothing
    /// left to deliver.
    was_used: bool,
    /// A whole range or a manifest came over the path.
    has_delivered: AtomicBool,
    _place: OwnPath,
}

impl<S> Drop for ForwardedStream<S> {
    /// The place is given back after this, so nobody gets the forwarder in between.
    fn drop(&mut self) {
        if self.was_used && !*self.has_delivered.get_mut() {
            lock(&self.failed).push(self.forwarder);
        }
    }
}

impl<S: BlockStream> BlockStream for ForwardedStream<S> {
    /// A whole range or a manifest came over this path.
    fn progress(&self) {
        self.has_delivered.store(true, Ordering::Relaxed);
        self.inner.progress();
    }
}

impl<S: BlockStream> AsyncRead for ForwardedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: BlockStream> AsyncWrite for ForwardedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.was_used = true;
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[cfg(test)]
mod tests;
