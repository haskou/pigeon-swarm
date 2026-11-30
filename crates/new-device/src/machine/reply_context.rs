// SPDX-License-Identifier: AGPL-3.0-only
//! The clocks, the timer and the cancel flag the steps of a reply hold across
//! their awaits.

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{
    clock::{Clock, Timer},
    local_protection::MonotonicClock,
};

use crate::cancel::CancelHandle;

/// What the steps of a reply need from the linking: the clocks, the timer and
/// the cancel flag, cloned out of it.
///
/// The steps hold this, not `&Machine`, across their awaits. With the real
/// connector the linking holds a connection that is `Send` but not `Sync`, and
/// a shared borrow of the linking would make the future of
/// [`Machine::send_reply`](super::Machine::send_reply) not `Send`, so a client
/// could not run it in `tokio::spawn` (the integration test
/// `the_linked_device_is_activated_into_a_profile_with_the_keys_it_registered`
/// of `pigeon-sdk` spawns it with the real connector).
#[derive(Clone)]
pub struct ReplyContext {
    /// The wall clock of the records and timestamps.
    pub clock: Arc<dyn Clock>,
    /// The suspend-counting clock the wait and the reply deadline are timed on.
    pub monotonic: Arc<dyn MonotonicClock>,
    /// The timer of the waits between two sends; liveness only, a deadline is
    /// read on `monotonic` (ADR 0004 section 4).
    pub timer: Arc<dyn Timer>,
    /// The cancel flag of the linking.
    pub cancel: CancelHandle,
}

impl ReplyContext {
    /// The time since `start` on the monotonic clock; a clock that reads
    /// before `start` counts as no time passed.
    pub(crate) fn elapsed_since(&self, start: Duration) -> Duration {
        self.monotonic.now().saturating_sub(start)
    }
}
