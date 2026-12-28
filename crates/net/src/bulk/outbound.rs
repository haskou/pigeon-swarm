// SPDX-License-Identifier: AGPL-3.0-only
//! The outbound places of one connection (ADR 0009 section 2.8). `yamux` ends
//! the whole connection at one stream too many, so the sender counts every
//! stream that the other end may still hold.
//!
//! When this end closes the connection, `yamux` does not wake the tasks that wait
//! for a stream of it, so the handler tells each stream here.

use std::{
    io, mem,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    task::{Context, Poll},
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

use super::{
    inbound::{Half, Waiters},
    relay_places::RelayPlaces,
};

/// The tasks that wait for one outbound stream; `None` after the end of its
/// connection.
pub(super) struct Link(Mutex<Option<Waiters>>);

impl Link {
    fn waiters(&self) -> MutexGuard<'_, Option<Waiters>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The outbound places of one connection.
pub(super) struct OutboundPlaces {
    free: Arc<Semaphore>,
    /// Places whose stream is gone and may still stand at the other end, each
    /// with the time it comes back. Never more than there are places.
    kept: Mutex<Vec<(Instant, OwnedSemaphorePermit)>>,
    stall_timeout: Duration,
    /// Of the streams that hold a place, and of a few that are gone.
    pub(super) links: Mutex<Vec<Weak<Link>>>,
}

impl OutboundPlaces {
    pub(super) fn new(places: usize, stall_timeout: Duration) -> Self {
        Self {
            free: Arc::new(Semaphore::new(places)),
            kept: Mutex::default(),
            stall_timeout,
            links: Mutex::default(),
        }
    }

    fn kept(&self) -> MutexGuard<'_, Vec<(Instant, OwnedSemaphorePermit)>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn links(&self) -> MutexGuard<'_, Vec<Weak<Link>>> {
        self.links.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The connection is gone: every task that waits for a stream of it wakes and
    /// finds the end, and nobody gets a place any more.
    pub(super) fn end_with_connection(&self) {
        self.free.close();
        let links = mem::take(&mut *self.links());
        for link in links.iter().filter_map(Weak::upgrade) {
            // Dropping the tasks wakes them: not under the lock.
            let waiters = link.waiters().take();
            drop(waiters);
        }
    }

    /// The free places. Nobody waits for one, so the places that are due come
    /// back here and need no timer.
    fn free_now(&self) -> Arc<Semaphore> {
        let now = Instant::now();
        self.kept().retain(|(free_at, _)| *free_at > now);
        Arc::clone(&self.free)
    }

    /// `count` places for the streams of a relay, all of them or none.
    pub(super) fn try_take_for_relay(&self, count: usize) -> Option<RelayPlaces> {
        let count = u32::try_from(count).ok()?;
        let held = self.free_now().try_acquire_many_owned(count).ok()?;
        Some(RelayPlaces::new(held))
    }

    /// A place, unless all are taken.
    pub(super) fn try_take(self: &Arc<Self>) -> Option<OutboundPlace> {
        let permit = self.free_now().try_acquire_owned().ok()?;
        let link = Arc::new(Link(Mutex::new(Some(Waiters::default()))));
        let mut links = self.links();
        links.retain(|link| link.strong_count() > 0);
        links.push(Arc::downgrade(&link));
        Some(OutboundPlace {
            places: Arc::clone(self),
            permit: Some(permit),
            released: false,
            link,
        })
    }
}

/// The place of one outbound stream. Dropped, it stays taken for one stall
/// timeout, because the other end may hold the stream unread for that long;
/// after [`OutboundPlace::release`] it comes back at once.
pub struct OutboundPlace {
    places: Arc<OutboundPlaces>,
    permit: Option<OwnedSemaphorePermit>,
    released: bool,
    link: Arc<Link>,
}

impl OutboundPlace {
    /// Runs one step of a read or a write of the stream. After the end of the
    /// connection a step that would wait is an error. The step comes first, so a
    /// read still gives what the transport has.
    pub(super) fn poll<T>(
        &self,
        half: Half,
        cx: &mut Context<'_>,
        step: impl FnOnce(&mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        // Before the step, so an end of the connection during it wakes the task.
        let is_connected = match self.link.waiters().as_mut() {
            Some(waiters) => {
                waiters.wait(half, cx.waker());
                true
            }
            None => false,
        };
        let done = step(cx);
        if done.is_pending() && !is_connected {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        done
    }

    /// The other end answered or refused, so it holds no unread stream.
    pub(super) const fn release(&mut self) {
        self.released = true;
    }
}

impl Drop for OutboundPlace {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        let free_at = Instant::now() + self.places.stall_timeout;
        let kept = self.permit.take().map(|permit| (free_at, permit));
        self.places.kept().extend(kept);
    }
}
