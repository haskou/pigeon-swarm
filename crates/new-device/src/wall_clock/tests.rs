// SPDX-License-Identifier: AGPL-3.0-only
//! SL-T4 (holder PS-779, HOLDER-C row 13): the one millisecond reading of the
//! linking comes from the injected clock and from nothing else, truncated to
//! the millisecond, and a time it cannot express is an error, never zero or a
//! default. A fixed clock stands in for the wall clock; it makes no key, as in
//! the clock tests of `pigeon-crypto`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pigeon_crypto::clock::Clock;

use super::now_ms;
use crate::error::LinkingError;

/// A clock that always reads the same time.
struct FixedClock(SystemTime);

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

#[test]
fn the_injected_time_is_read_to_the_millisecond() {
    // 123.999999 ms past the second: the reading drops the rest and never
    // rounds up, as the bundle stamp and the `Put` timestamp did before the move.
    let clock = FixedClock(UNIX_EPOCH + Duration::new(1_700_000_000, 123_999_999));
    assert_eq!(now_ms(&clock), Ok(1_700_000_000_123));
}

#[test]
fn the_epoch_itself_reads_zero() {
    assert_eq!(now_ms(&FixedClock(UNIX_EPOCH)), Ok(0));
}

#[test]
fn a_clock_before_the_epoch_is_unusable() {
    let clock = FixedClock(UNIX_EPOCH - Duration::from_millis(1));
    assert_eq!(now_ms(&clock), Err(LinkingError::ClockUnusable));
}
