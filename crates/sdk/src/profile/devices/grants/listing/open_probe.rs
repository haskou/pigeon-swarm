// SPDX-License-Identifier: AGPL-3.0-only
//! A counter of the received write keys alive at once, for the tests that
//! prove the provisioning opens one received grant at a time (ADR 0025 section
//! 2.8.6). Every open of a received grant for the provisioning goes through
//! [`Profile::with_received_grant`](crate::Profile), which holds one
//! [`OpenGrant`] for as long as the key is alive. The counts are per thread,
//! because the tests of one process run on several threads.

use std::cell::Cell;

thread_local! {
    /// The keys alive now, and the most alive at once, since the last reset.
    static COUNTS: Cell<Counts> = const { Cell::new(Counts { alive: 0, most: 0, opened: 0 }) };
}

#[derive(Clone, Copy)]
struct Counts {
    alive: usize,
    most: usize,
    opened: usize,
}

/// One received key alive; the count falls when the guard drops.
pub(in crate::profile) struct OpenGrant;

/// Counts one more key alive until the guard drops.
pub(in crate::profile) fn count_open() -> OpenGrant {
    let now = COUNTS.get();
    let alive = now.alive + 1;
    COUNTS.set(Counts {
        alive,
        most: now.most.max(alive),
        opened: now.opened + 1,
    });
    OpenGrant
}

impl Drop for OpenGrant {
    fn drop(&mut self) {
        let now = COUNTS.get();
        COUNTS.set(Counts {
            alive: now.alive - 1,
            ..now
        });
    }
}

/// What the probe counted on this thread: (alive now, most alive at once,
/// opened in all).
pub(in crate::profile) fn read() -> (usize, usize, usize) {
    let now = COUNTS.get();
    (now.alive, now.most, now.opened)
}

/// Starts a new count on this thread.
pub(in crate::profile) fn reset() {
    COUNTS.set(Counts {
        alive: 0,
        most: 0,
        opened: 0,
    });
}
