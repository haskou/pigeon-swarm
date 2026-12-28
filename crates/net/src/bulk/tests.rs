// SPDX-License-Identifier: AGPL-3.0-only
//! Specification of the bulk streams: the limits, the places and the clock over
//! real TLS and `yamux` on the memory transport, and the rule for relays on the
//! handlers alone. The clock is paused and only the tests move it, so every
//! time is exact and no test waits.

mod bench;
mod clock;
mod consumer;
mod full;
mod limits;
pub(crate) mod network;
mod offer;
mod outbound;
mod places;
mod relay;
mod relay_places;

use std::time::Duration;

use libp2p::StreamProtocol;

use super::BulkLimits;

/// The stall timeout of the tests.
const STALL: Duration = Duration::from_secs(30);

/// One second before a stall timeout is over.
const LATE: Duration = Duration::from_secs(29);

const SECOND: Duration = Duration::from_secs(1);
pub(crate) const MILLISECOND: Duration = Duration::from_millis(1);

const PROTOCOL: StreamProtocol = StreamProtocol::new("/bulk-test/one");
const OTHER_PROTOCOL: StreamProtocol = StreamProtocol::new("/bulk-test/two");

/// The last moment before `time`.
pub(crate) fn just_before(time: Duration) -> Duration {
    time.checked_sub(MILLISECOND).expect("a millisecond")
}

/// Limits of `per_connection` and `in_all` places, under a request stream cap
/// of `cap`.
fn limits(per_connection: usize, in_all: usize, cap: usize) -> BulkLimits {
    BulkLimits::new(per_connection, in_all, STALL, cap).expect("limits in their range")
}
