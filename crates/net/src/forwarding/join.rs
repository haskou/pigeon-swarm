// SPDX-License-Identifier: AGPL-3.0-only
//! The two hops of a path, joined at the forwarder (ADR 0040 sections 2.6 and
//! 2.9). It copies bytes in both directions and understands none of them.

use std::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use libp2p::futures::AsyncWrite;
use tokio::time::{Instant, Sleep, sleep};

use super::PATH_BUFFER_BYTES;
use crate::blocks::BlockStream;

/// What one path may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JoinLimits {
    /// The bytes of both directions together.
    pub bytes: u64,
    /// The time from the join to the end.
    pub life: Duration,
    /// The time without a byte in either direction.
    pub idle: Duration,
}

/// The bytes that a forwarder may pass on in a day, and its count of them.
pub trait PathMeter: Send {
    /// Takes up to `wanted` bytes from what is left of the day, before they are
    /// written to the second hop, and says how many it took.
    fn take(&mut self, wanted: u64) -> u64;

    /// Counts bytes that were written to the second hop.
    fn passed_on(&mut self, bytes: u64);
}

/// Why a path ended at the forwarder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathEnd {
    /// A hop ended or failed.
    HopClosed,
    /// No byte for the idle time.
    Idle,
    /// It lived for its time.
    TooOld,
    /// It moved its bytes.
    PathBytes,
    /// The bytes of the day are used up.
    DayBytes,
}

/// What a path may still move, and how long it may stand still.
struct Budget<'a, M> {
    /// The bytes that the path has left.
    path: u64,
    /// The day gave less than was asked: nothing more is asked of it.
    day_is_spent: bool,
    meter: &'a mut M,
    /// The time without a byte that ends the path.
    idle: Duration,
    /// Runs out when no byte was written for that time.
    standstill: Pin<Box<Sleep>>,
}

impl<M: PathMeter> Budget<'_, M> {
    /// Takes the bytes of a chunk of `length` from the path and from the day, and says
    /// how many of them may be written.
    fn take(&mut self, length: usize) -> usize {
        if self.day_is_spent {
            return 0;
        }
        let wanted = self.path.min(length as u64);
        let taken = self.meter.take(wanted);
        self.day_is_spent = taken < wanted;
        self.path -= taken;
        // At most `length`.
        usize::try_from(taken).unwrap_or(length)
    }

    /// Counts bytes that were written, and starts the idle time again. The path is
    /// polled once more, so that it copies on after other work had its turn.
    fn passed_on(&mut self, written: usize, cx: &Context<'_>) {
        self.meter.passed_on(written as u64);
        self.standstill.as_mut().reset(Instant::now() + self.idle);
        cx.waker().wake_by_ref();
    }

    /// Why the path ends once everything that was taken is written, if it does.
    const fn end(&self) -> Option<PathEnd> {
        if self.day_is_spent {
            Some(PathEnd::DayBytes)
        } else if self.path == 0 {
            Some(PathEnd::PathBytes)
        } else {
            None
        }
    }
}

/// One direction of a path: a chunk that came from one hop and goes to the other.
struct Way {
    buffer: Box<[u8]>,
    /// The part of the buffer that is not written yet.
    start: usize,
    end: usize,
    /// How much of that part the budget gave.
    granted: usize,
    /// The hop that it reads gives no more, or the one that it writes takes no more.
    closed: bool,
}

impl Way {
    fn new() -> Self {
        Self {
            buffer: vec![0; PATH_BUFFER_BYTES].into_boxed_slice(),
            start: 0,
            end: 0,
            granted: 0,
            closed: false,
        }
    }

    const fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// Reads a chunk when the last one is written, then writes what it can of it. A
    /// byte that is written is progress of both hops.
    fn step<R, W, M>(
        &mut self,
        from: &mut R,
        to: &mut W,
        budget: &mut Budget<'_, M>,
        cx: &mut Context<'_>,
    ) where
        R: BlockStream,
        W: BlockStream,
        M: PathMeter,
    {
        if self.is_empty() && !self.closed {
            match Pin::new(&mut *from).poll_read(cx, &mut self.buffer) {
                Poll::Ready(Ok(length @ 1..)) => (self.start, self.end) = (0, length),
                Poll::Ready(_) => self.closed = true,
                Poll::Pending => {}
            }
        }
        if self.granted == 0 {
            self.granted = budget.take(self.end - self.start);
        }
        if self.granted == 0 {
            // What was written before may wait in the stream.
            let _ = Pin::new(to).poll_flush(cx);
            return;
        }
        let chunk = &self.buffer[self.start..self.start + self.granted];
        match Pin::new(&mut *to).poll_write(cx, chunk) {
            Poll::Ready(Ok(written @ 1..)) => {
                self.start += written;
                self.granted -= written;
                budget.passed_on(written, cx);
                from.progress();
                to.progress();
            }
            Poll::Ready(_) => {
                (self.start, self.granted) = (self.end, 0);
                self.closed = true;
            }
            Poll::Pending => {}
        }
    }
}

/// Copies between the two hops until the path ends, and closes both.
///
/// It reads from one hop only what the other has room for: at most
/// [`PATH_BUFFER_BYTES`] of a direction are in memory.
/// A byte that it took from a hop before the end is written before the hops are
/// closed, unless the other hop has no room for it. Each byte that is passed on
/// is progress of both hops.
pub async fn join<R, T, M>(
    mut requester: R,
    mut target: T,
    limits: &JoinLimits,
    meter: &mut M,
) -> PathEnd
where
    R: BlockStream,
    T: BlockStream,
    M: PathMeter,
{
    let mut budget = Budget {
        path: limits.bytes,
        day_is_spent: false,
        meter,
        idle: limits.idle,
        standstill: Box::pin(sleep(limits.idle)),
    };
    let (mut forth, mut back) = (Way::new(), Way::new());
    let mut life = Box::pin(sleep(limits.life));
    let end = poll_fn(|cx| {
        // One chunk of each direction at a time.
        forth.step(&mut requester, &mut target, &mut budget, cx);
        back.step(&mut target, &mut requester, &mut budget, cx);
        if (forth.closed && forth.is_empty()) || (back.closed && back.is_empty()) {
            return Poll::Ready(PathEnd::HopClosed);
        }
        if forth.granted + back.granted == 0
            && let Some(end) = budget.end()
        {
            return Poll::Ready(end);
        }
        if life.as_mut().poll(cx).is_ready() {
            return Poll::Ready(PathEnd::TooOld);
        }
        budget.standstill.as_mut().poll(cx).map(|()| PathEnd::Idle)
    })
    .await;
    close(&mut requester).await;
    close(&mut target).await;
    end
}

/// Ends a hop in the regular way. A hop that cannot take that now is dropped as it is:
/// the end of a path waits for nobody.
async fn close<S: AsyncWrite + Unpin>(stream: &mut S) {
    poll_fn(|cx| {
        let _ = Pin::new(&mut *stream).poll_close(cx);
        Poll::Ready(())
    })
    .await;
}

#[cfg(test)]
mod tests;
