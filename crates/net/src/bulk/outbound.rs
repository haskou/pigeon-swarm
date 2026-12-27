// SPDX-License-Identifier: AGPL-3.0-only
//! The outbound places of one connection (ADR 0009 section 2.8). `yamux` ends
//! the whole connection at one stream too many, so the sender counts every
//! stream that the other end may still hold.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::Instant,
};

/// The outbound places of one connection.
pub(super) struct OutboundPlaces {
    free: Arc<Semaphore>,
    /// Places whose stream is gone and may still stand at the other end, each
    /// with the time it comes back. Never more than there are places.
    kept: Mutex<Vec<(Instant, OwnedSemaphorePermit)>>,
    stall_timeout: Duration,
}

impl OutboundPlaces {
    pub(super) fn new(places: usize, stall_timeout: Duration) -> Self {
        Self {
            free: Arc::new(Semaphore::new(places)),
            kept: Mutex::default(),
            stall_timeout,
        }
    }

    fn kept(&self) -> MutexGuard<'_, Vec<(Instant, OwnedSemaphorePermit)>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place, unless all are taken. Nobody waits for one, so the places that
    /// are due come back here and need no timer.
    pub(super) fn try_take(self: &Arc<Self>) -> Option<OutboundPlace> {
        let now = Instant::now();
        self.kept().retain(|(free_at, _)| *free_at > now);
        let permit = Arc::clone(&self.free).try_acquire_owned().ok()?;
        Some(OutboundPlace {
            places: Arc::clone(self),
            permit: Some(permit),
            released: false,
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
}

impl OutboundPlace {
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
