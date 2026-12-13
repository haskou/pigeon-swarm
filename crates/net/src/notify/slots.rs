// SPDX-License-Identifier: AGPL-3.0-only
//! The notify streams one connection holds (ADR 0036 rule 5, first row): a
//! count shared by the handler of the connection and the tasks that hold its
//! streams. A stream takes a [`NotifySlot`] when it is negotiated, before a byte
//! of it is read, and gives it back by dropping it, wherever the stream ends.
//!
//! The slot is not what keeps the connection open: a live `libp2p` `Stream`
//! does (the swarm counts them), so a connection with a notify stream is not
//! idle and one without is closed after the idle timeout (ADR 0036 rule 4, last
//! bullet).

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

/// The count of one connection. The handler is the only one that takes a slot;
/// any task may give one back.
#[derive(Debug, Default)]
pub(super) struct Slots {
    held: AtomicUsize,
}

impl Slots {
    /// A slot, unless `cap` are held.
    pub(super) fn try_take(self: &Arc<Self>, cap: usize) -> Option<NotifySlot> {
        self.held
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                (held < cap).then_some(held + 1)
            })
            .ok()?;
        Some(NotifySlot {
            slots: Arc::clone(self),
        })
    }
}

/// One notify stream's share of its connection. Hold it as long as the stream
/// lives; dropping it frees the place for the next stream of the connection.
#[derive(Debug)]
pub struct NotifySlot {
    slots: Arc<Slots>,
}

impl Drop for NotifySlot {
    fn drop(&mut self) {
        self.slots.held.fetch_sub(1, Ordering::AcqRel);
    }
}
