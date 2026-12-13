// SPDX-License-Identifier: AGPL-3.0-only
//! No crate above `pigeon-platform` starts a suspend-counting clock of its own
//! (E0624): a fresh clock would restart the origin of every deadline measured
//! on it. The one product clock is the clock of the process, which has one
//! origin for every reader.
use pigeon_platform::monotonic::SuspendCountingClock;

fn main() {
    let _fresh = SuspendCountingClock::start();
}
