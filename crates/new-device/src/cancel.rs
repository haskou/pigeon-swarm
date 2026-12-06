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

use pigeon_crypto::clock::{Timer, timeout};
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

    /// Sleeps `interval` on `timer`, or less when cancelled meanwhile. The wait
    /// between two sends of a `Register` (`register_reply_mailboxes`) sleeps
    /// here too, so a cancel ends it.
    pub(crate) async fn sleep(&self, timer: &dyn Timer, interval: Duration) {
        let _ = timeout(timer, interval, self.wake.notified()).await;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        future::{pending, ready},
        sync::Mutex,
    };

    use pigeon_crypto::clock::TimerSleep;

    use super::*;

    /// A timer whose sleeps end at once and that records every duration it was
    /// asked for.
    #[derive(Default)]
    struct RecordingTimer {
        asked: Mutex<Vec<Duration>>,
    }

    impl Timer for RecordingTimer {
        fn sleep(&self, duration: Duration) -> TimerSleep {
            self.asked.lock().unwrap().push(duration);
            Box::pin(ready(()))
        }
    }

    /// A timer whose sleeps never end: only a cancel can end a wait on it.
    struct StuckTimer;

    impl Timer for StuckTimer {
        fn sleep(&self, _duration: Duration) -> TimerSleep {
            Box::pin(pending())
        }
    }

    #[tokio::test]
    async fn a_sleep_asks_the_timer_for_its_interval() {
        let timer = RecordingTimer::default();

        CancelHandle::default()
            .sleep(&timer, Duration::from_secs(7))
            .await;

        assert_eq!(*timer.asked.lock().unwrap(), [Duration::from_secs(7)]);
    }

    #[tokio::test]
    async fn a_sleep_ends_when_the_timer_ends_with_no_cancel() {
        let handle = CancelHandle::default();

        handle
            .sleep(&RecordingTimer::default(), Duration::MAX)
            .await;

        assert!(!handle.is_cancelled());
    }

    #[tokio::test]
    async fn a_cancel_ends_a_sleep_that_the_timer_never_ends() {
        let handle = CancelHandle::default();
        let canceller = handle.clone();

        let ((), ()) = tokio::join!(handle.sleep(&StuckTimer, Duration::MAX), async move {
            canceller.cancel();
        });

        assert!(handle.is_cancelled());
    }
}
