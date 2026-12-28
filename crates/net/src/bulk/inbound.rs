// SPDX-License-Identifier: AGPL-3.0-only
//! The inbound streams of one connection: who waits, who is accepted, and the
//! stall clock of both (ADR 0009 section 2.8).
//!
//! A stream takes a place of its connection first and one of the behaviour
//! second, so a connection never has more turns in the shared line than it has
//! places. The handler can end an accepted stream at any time, also when its
//! consumer never polls it again.

use std::{
    collections::VecDeque,
    future::Future as _,
    io, mem,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    task::{Context, Poll, Waker},
    time::Duration,
};

use libp2p::{StreamProtocol, futures::future::BoxFuture, swarm::Stream};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep, sleep_until},
};

/// The place of a stream on its connection and its place in the behaviour.
/// Dropping them gives both back.
struct Places {
    _connection: OwnedSemaphorePermit,
    _in_all: OwnedSemaphorePermit,
}

/// Waits for both places, in the order that the module states. `None` is for a
/// closed semaphore, and none is ever closed.
async fn take_places(connection: Arc<Semaphore>, in_all: Arc<Semaphore>) -> Option<Places> {
    Some(Places {
        _connection: connection.acquire_owned().await.ok()?,
        _in_all: in_all.acquire_owned().await.ok()?,
    })
}

/// A negotiated stream that nobody reads yet.
struct Waiting {
    stream: Stream,
    protocol: StreamProtocol,
    ends: Instant,
    places: BoxFuture<'static, Option<Places>>,
}

/// Which half of a stream a task waits for. The halves may belong to two tasks.
#[derive(Debug, Clone, Copy)]
pub(super) enum Half {
    Read,
    Write,
}

/// The tasks that wait for a stream. Dropping them wakes both: a QUIC stream
/// that this end drops forgets its tasks, and they would wait for ever.
#[derive(Default)]
pub(super) struct Waiters {
    reader: Option<Waker>,
    writer: Option<Waker>,
}

impl Waiters {
    /// Remembers the task that waits for `half`, in place of an earlier one.
    pub(super) fn wait(&mut self, half: Half, waker: &Waker) {
        let waiter = match half {
            Half::Read => &mut self.reader,
            Half::Write => &mut self.writer,
        };
        *waiter = Some(waker.clone());
    }
}

impl Drop for Waiters {
    fn drop(&mut self) {
        for waker in [self.reader.take(), self.writer.take()] {
            waker.into_iter().for_each(Waker::wake);
        }
    }
}

/// An accepted stream, its places and the tasks that wait for it.
struct Live {
    stream: Stream,
    /// None for a stream that is only told that there is no place.
    _places: Option<Places>,
    ends: Instant,
    waiters: Waiters,
}

enum State {
    Live(Box<Live>),
    /// The handler took the stream back; reads and writes fail with this.
    Ended(io::ErrorKind),
}

/// An accepted stream, shared by its consumer and the handler. The consumer
/// alone keeps it alive.
pub(super) struct Accepted {
    state: Mutex<State>,
    stall_timeout: Duration,
}

impl Accepted {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts the stall timeout again.
    pub(super) fn progress(&self) {
        if let State::Live(live) = &mut *self.state() {
            live.ends = Instant::now() + self.stall_timeout;
        }
    }

    /// Runs one step of a read or a write, or says how the stream ended.
    pub(super) fn poll<T>(
        &self,
        half: Half,
        cx: &mut Context<'_>,
        step: impl FnOnce(Pin<&mut Stream>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match &mut *self.state() {
            State::Live(live) => {
                live.waiters.wait(half, cx.waker());
                step(Pin::new(&mut live.stream), cx)
            }
            State::Ended(kind) => Poll::Ready(Err((*kind).into())),
        }
    }

    /// Ends the stream if its stall timeout is over at `now`. Gives the end of
    /// a stream that goes on.
    fn end_if_due(&self, now: Instant) -> Option<Instant> {
        let mut state = self.state();
        match &*state {
            State::Live(live) if live.ends > now => Some(live.ends),
            State::Live(_) => {
                let ended = mem::replace(&mut *state, State::Ended(io::ErrorKind::TimedOut));
                // The stream wakes tasks when it goes: not under the lock.
                drop(state);
                drop(ended);
                None
            }
            State::Ended(_) => None,
        }
    }

    /// Ends the stream because its connection is gone.
    fn end_with_connection(&self) {
        let end = State::Ended(io::ErrorKind::ConnectionAborted);
        let ended = mem::replace(&mut *self.state(), end);
        drop(ended);
    }
}

/// The inbound streams of one connection.
pub(super) struct InboundStreams {
    places: Arc<Semaphore>,
    places_in_all: Arc<Semaphore>,
    stall_timeout: Duration,
    /// In order of arrival. Each entry is a live stream of the connection, so
    /// the stream limit of the transport bounds the list.
    waiting: VecDeque<Waiting>,
    accepted: Vec<Weak<Accepted>>,
    alarm: Option<Pin<Box<Sleep>>>,
}

impl InboundStreams {
    /// The streams of a connection with `places` of its own beside the
    /// `places_in_all` that it shares with every other connection.
    pub(super) const fn new(
        places: Arc<Semaphore>,
        places_in_all: Arc<Semaphore>,
        stall_timeout: Duration,
    ) -> Self {
        Self {
            places,
            places_in_all,
            stall_timeout,
            waiting: VecDeque::new(),
            accepted: Vec::new(),
            alarm: None,
        }
    }

    /// Puts a negotiated stream at the end of the line. Its clock starts now.
    pub(super) fn arrived(&mut self, stream: Stream, protocol: StreamProtocol) {
        let places = take_places(Arc::clone(&self.places), Arc::clone(&self.places_in_all));
        self.waiting.push_back(Waiting {
            stream,
            protocol,
            ends: Instant::now() + self.stall_timeout,
            places: Box::pin(places),
        });
    }

    /// Ends every stream whose time is over, then gives the next stream that
    /// has its places. Pending, it wakes the task for the next of either.
    pub(super) fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<(StreamProtocol, Arc<Accepted>)> {
        let now = Instant::now();
        let next_stall = self.end_stalled(now);
        self.waiting.retain(|waiting| waiting.ends > now);
        if let Some(accepted) = self.accept_next(now, cx) {
            return Poll::Ready(accepted);
        }
        // The line is in order of arrival, so its first stream ends first.
        let first_waiting = self.waiting.front().map(|waiting| waiting.ends);
        if let Some(next_end) = next_stall.into_iter().chain(first_waiting).min() {
            self.set_alarm(next_end, cx);
        }
        Poll::Pending
    }

    /// Ends the accepted streams without a finished unit for a whole timeout
    /// and forgets those that are gone. Gives the earliest end that is left.
    fn end_stalled(&mut self, now: Instant) -> Option<Instant> {
        let mut earliest = None;
        self.accepted.retain(|accepted| {
            let end = accepted
                .upgrade()
                .and_then(|accepted| accepted.end_if_due(now));
            earliest = earliest.into_iter().chain(end).min();
            end.is_some()
        });
        earliest
    }

    /// The first stream of the line that has both places now.
    fn accept_next(
        &mut self,
        now: Instant,
        cx: &mut Context<'_>,
    ) -> Option<(StreamProtocol, Arc<Accepted>)> {
        let (index, places) =
            self.waiting
                .iter_mut()
                .enumerate()
                .find_map(|(index, waiting)| match waiting.places.as_mut().poll(cx) {
                    Poll::Ready(places) => Some((index, places)),
                    Poll::Pending => None,
                })?;
        let Waiting {
            stream, protocol, ..
        } = self.waiting.remove(index)?;
        Some((protocol, self.accept(stream, Some(places?), now)))
    }

    /// Accepts a negotiated stream that does not wait, and says whether it has its
    /// places. One without them holds nothing back from the others.
    pub(super) fn accept_at_once(&mut self, stream: Stream) -> (Arc<Accepted>, bool) {
        let of = |places: &Arc<Semaphore>| Arc::clone(places).try_acquire_owned().ok();
        let places = of(&self.places)
            .zip(of(&self.places_in_all))
            .map(|(connection, in_all)| Places {
                _connection: connection,
                _in_all: in_all,
            });
        let has_places = places.is_some();
        (self.accept(stream, places, Instant::now()), has_places)
    }

    /// The accepted stream, whose stall timeout runs from `now`.
    fn accept(&mut self, stream: Stream, places: Option<Places>, now: Instant) -> Arc<Accepted> {
        let accepted = Arc::new(Accepted {
            state: Mutex::new(State::Live(Box::new(Live {
                stream,
                _places: places,
                ends: now + self.stall_timeout,
                waiters: Waiters::default(),
            }))),
            stall_timeout: self.stall_timeout,
        });
        self.accepted.push(Arc::downgrade(&accepted));
        accepted
    }

    /// Wakes the task at `end`.
    fn set_alarm(&mut self, end: Instant, cx: &mut Context<'_>) {
        let alarm = self.alarm.get_or_insert_with(|| Box::pin(sleep_until(end)));
        if alarm.deadline() != end {
            alarm.as_mut().reset(end);
        }
        if alarm.as_mut().poll(cx).is_ready() {
            // The time ran out since the caller read the clock.
            cx.waker().wake_by_ref();
        }
    }
}

impl Drop for InboundStreams {
    /// The connection is gone: its places come back, also those of streams that
    /// a consumer still holds.
    fn drop(&mut self) {
        for accepted in self.accepted.iter().filter_map(Weak::upgrade) {
            accepted.end_with_connection();
        }
    }
}
