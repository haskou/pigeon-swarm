// SPDX-License-Identifier: AGPL-3.0-only
//! The clocks and the cancel flag the steps of a reply hold across their awaits (moved out of
//! `new_device.rs` to keep that file under the size limit; no behaviour changed).

use std::{sync::Arc, time::Duration};

use pigeon_crypto::{clock::Clock, local_protection::MonotonicClock};

use super::CancelHandle;

/// What the steps of a reply need from the linking: the clocks and the cancel
/// flag, cloned out of it.
///
/// The steps hold this, not `&NewDeviceLinking`, across their awaits. With the
/// real connector the linking holds a connection that is `Send` but not
/// `Sync`, and a shared borrow of the linking would make the future of
/// [`super::NewDeviceLinking::send_reply`] not `Send`, so a client could not run it
/// in `tokio::spawn` (PS-711; the integration test
/// `the_linked_device_is_activated_into_a_profile_with_the_keys_it_registered`
/// spawns it with the real connector).
#[derive(Clone)]
pub(super) struct ReplyContext {
    pub(super) clock: Arc<dyn Clock>,
    pub(super) monotonic: Arc<dyn MonotonicClock>,
    pub(super) cancel: CancelHandle,
}

impl ReplyContext {
    /// The time since `start` on the monotonic clock; a clock that reads
    /// before `start` counts as no time passed.
    pub(super) fn elapsed_since(&self, start: Duration) -> Duration {
        self.monotonic.now().saturating_sub(start)
    }
}
