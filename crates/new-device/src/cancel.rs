// SPDX-License-Identifier: AGPL-3.0-only
//! The cancel flag of a linking, shared between the machine and the task that
//! may cancel it (ADR 0025 section 2.8.5).

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::sync::Notify;

/// Cancels a linking from another task. Cloneable; cancelling twice is the same
/// as once.
#[derive(Clone, Default)]
pub struct CancelHandle {
    flag: Arc<AtomicBool>,
    wake: Arc<Notify>,
}

impl CancelHandle {
    /// Asks the linking to wipe itself at its next step; wakes a wait that is
    /// sleeping between two fetches.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::SeqCst);
        self.wake.notify_one();
    }

    /// Whether [`CancelHandle::cancel`] was called on this handle or a clone.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Sleeps `interval`, or less when cancelled meanwhile. The wait between
    /// two sends of a `Register` (`register_reply_mailboxes`) sleeps here too,
    /// so a cancel ends it.
    pub(crate) async fn sleep(&self, interval: Duration) {
        let _ = tokio::time::timeout(interval, self.wake.notified()).await;
    }
}
