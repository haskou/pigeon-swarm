// SPDX-License-Identifier: AGPL-3.0-only
//! Control of `own_api_clock_start_is_private`: the clock of the process is
//! reachable from above `pigeon-platform`, every call returns the same clock,
//! and it is handed on as the sealed `MonotonicClock` port.
use std::sync::Arc;

use pigeon_crypto::local_protection::MonotonicClock;
use pigeon_platform::monotonic::SuspendCountingClock;

fn main() {
    let first: Arc<SuspendCountingClock> = SuspendCountingClock::process();
    let second = SuspendCountingClock::process();
    assert!(Arc::ptr_eq(&first, &second));
    let port: Arc<dyn MonotonicClock> = first;
    let _ = port.now();
}
