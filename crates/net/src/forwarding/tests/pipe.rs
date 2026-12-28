// SPDX-License-Identifier: AGPL-3.0-only
//! A stream in memory with two ends and little room, as a hop has it: a writer
//! waits until the reader made room. A test sees what each end moved, and can
//! cut the stream or change a byte on its way.

use std::{
    collections::VecDeque,
    fmt, io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll, Waker},
};

use libp2p::futures::{AsyncRead, AsyncWrite};

use crate::blocks::BlockStream;

/// The window of a stream of a node.
pub(super) const WINDOW: usize = 256 * 1024;

/// One direction.
#[derive(Default)]
struct Way {
    waiting: VecDeque<u8>,
    room: usize,
    /// All that was written so far.
    written: Vec<u8>,
    /// The writer closed it or is gone.
    ended: bool,
    /// The reader is gone.
    unread: bool,
    wakers: Vec<Waker>,
}

impl Way {
    fn wake(&mut self) {
        self.wakers.drain(..).for_each(Waker::wake);
    }
}

/// What both ends and the test share: the two ways and the progress that each
/// end reported.
struct Shared {
    ways: [Way; 2],
    progress: [usize; 2],
}

type Handle = Arc<Mutex<Shared>>;

fn lock(shared: &Handle) -> MutexGuard<'_, Shared> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One end of the stream.
pub(super) struct End {
    shared: Handle,
    /// The way that it writes; it reads the other one.
    writes: usize,
}

/// The view of the test on one end.
#[derive(Clone)]
pub(super) struct Watch {
    shared: Handle,
    writes: usize,
}

/// Both ends of a stream that keeps at most `room` bytes of each direction.
pub(super) fn pipe(room: usize) -> (End, End) {
    let way = || Way {
        room,
        ..Way::default()
    };
    let shared = Arc::new(Mutex::new(Shared {
        ways: [way(), way()],
        progress: [0; 2],
    }));
    let end = |writes| End {
        shared: Arc::clone(&shared),
        writes,
    };
    (end(0), end(1))
}

impl fmt::Debug for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("End").finish_non_exhaustive()
    }
}

impl End {
    pub(super) fn watch(&self) -> Watch {
        Watch {
            shared: Arc::clone(&self.shared),
            writes: self.writes,
        }
    }
}

impl Watch {
    /// All that this end wrote.
    pub(super) fn written(&self) -> Vec<u8> {
        lock(&self.shared).ways[self.writes].written.clone()
    }

    /// How many bytes this end read.
    pub(super) fn read(&self) -> usize {
        let way = &lock(&self.shared).ways[1 - self.writes];
        way.written.len() - way.waiting.len()
    }

    /// How often this end reported progress.
    pub(super) fn progress(&self) -> usize {
        lock(&self.shared).progress[self.writes]
    }

    /// Whether this end closed its half or is gone.
    pub(super) fn is_closed(&self) -> bool {
        lock(&self.shared).ways[self.writes].ended
    }
}

impl Drop for End {
    fn drop(&mut self) {
        let mut shared = lock(&self.shared);
        let own = &mut shared.ways[self.writes];
        own.ended = true;
        own.wake();
        let other = &mut shared.ways[1 - self.writes];
        other.unread = true;
        other.wake();
    }
}

impl BlockStream for End {
    fn progress(&self) {
        lock(&self.shared).progress[self.writes] += 1;
    }
}

impl AsyncRead for End {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let way = &mut lock(&self.shared).ways[1 - self.writes];
        let count = buf.len().min(way.waiting.len());
        if count == 0 && !way.ended && !buf.is_empty() {
            way.wakers.push(cx.waker().clone());
            return Poll::Pending;
        }
        for (place, byte) in buf.iter_mut().zip(way.waiting.drain(..count)) {
            *place = byte;
        }
        way.wake();
        Poll::Ready(Ok(count))
    }
}

impl AsyncWrite for End {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let way = &mut lock(&self.shared).ways[self.writes];
        if way.unread || way.ended {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let count = buf.len().min(way.room - way.waiting.len());
        if count == 0 && !buf.is_empty() {
            way.wakers.push(cx.waker().clone());
            return Poll::Pending;
        }
        way.waiting.extend(&buf[..count]);
        way.written.extend_from_slice(&buf[..count]);
        way.wake();
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        let way = &mut lock(&self.shared).ways[self.writes];
        way.ended = true;
        way.wake();
        Poll::Ready(Ok(()))
    }
}
