// SPDX-License-Identifier: AGPL-3.0-only
//! Both hops get the regular end of a stream, which a hop that is only dropped does
//! not get: the other end would take it for a reset. And what the budget gave is written
//! before that, however little a hop takes at once.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use libp2p::futures::AsyncRead;

use super::*;

/// A hop that has nothing to read and counts how often it is closed.
struct Closing(Arc<AtomicUsize>);

impl AsyncRead for Closing {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
}

impl AsyncWrite for Closing {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    /// Never done, as with a peer that gives no window: the path ends all the same.
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Poll::Pending
    }
}

impl BlockStream for Closing {
    fn progress(&self) {}
}

struct NoBytes;

impl PathMeter for NoBytes {
    fn take(&mut self, _: u64) -> u64 {
        0
    }

    fn passed_on(&mut self, _: u64) {}
}

#[tokio::test(start_paused = true)]
async fn the_end_of_a_path_closes_each_hop_once_and_waits_for_neither() {
    let hops = [Arc::<AtomicUsize>::default(), Arc::default()];
    let [requester, target] = hops.each_ref().map(|hop| Closing(Arc::clone(hop)));
    let limits = JoinLimits {
        bytes: 1,
        life: Duration::from_secs(2),
        idle: Duration::from_secs(1),
    };

    let ended = join(requester, target, &limits, &mut NoBytes).await;

    assert_eq!(ended, PathEnd::Idle);
    assert_eq!(hops.map(|hop| hop.load(Ordering::Relaxed)), [1, 1]);
}

/// A hop that has one chunk to read, and takes one byte of a write.
struct OneByte {
    chunk: Option<&'static [u8]>,
    taken: Arc<AtomicUsize>,
}

impl AsyncRead for OneByte {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buffer: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.chunk.take().map_or(Poll::Pending, |chunk| {
            buffer[..chunk.len()].copy_from_slice(chunk);
            Poll::Ready(Ok(chunk.len()))
        })
    }
}

impl AsyncWrite for OneByte {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.taken.fetch_add(1, Ordering::Relaxed);
        Poll::Ready(Ok(1))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl BlockStream for OneByte {
    fn progress(&self) {}
}

struct AllBytes;

impl PathMeter for AllBytes {
    fn take(&mut self, wanted: u64) -> u64 {
        wanted
    }

    fn passed_on(&mut self, _: u64) {}
}

#[tokio::test(start_paused = true)]
async fn the_last_bytes_of_a_path_are_written_before_it_ends() {
    let taken = Arc::<AtomicUsize>::default();
    let requester = OneByte {
        chunk: Some(b"seven b"),
        taken: Arc::default(),
    };
    let target = OneByte {
        chunk: None,
        taken: Arc::clone(&taken),
    };
    let limits = JoinLimits {
        bytes: 7,
        life: Duration::from_secs(2),
        idle: Duration::from_secs(1),
    };

    let ended = join(requester, target, &limits, &mut AllBytes).await;

    assert_eq!(ended, PathEnd::PathBytes);
    assert_eq!(taken.load(Ordering::Relaxed), 7);
}
