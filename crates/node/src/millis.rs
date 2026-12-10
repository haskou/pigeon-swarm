// SPDX-License-Identifier: AGPL-3.0-only
//! The one place where the node turns time into milliseconds: the clock read
//! of a request and the saturating conversion of a duration. Both saturate
//! instead of failing, so a value outside the representable range only makes a
//! window check refuse.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::clock::Clock;

/// `duration` in whole milliseconds, never above `u64::MAX`.
pub(crate) fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The node's time in milliseconds since the Unix epoch, read once per
/// request. A clock before the epoch reads 0, which refuses every timestamp as
/// too far ahead (fail closed); a clock far beyond the representable range
/// reads `u64::MAX`.
pub(crate) fn node_time_ms(clock: &dyn Clock) -> u64 {
    duration_millis(clock.now().duration_since(UNIX_EPOCH).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use pigeon_platform::clock::ManualClock;

    use super::*;

    #[test]
    fn duration_millis_truncates_to_whole_milliseconds() {
        assert_eq!(duration_millis(Duration::from_micros(1_999)), 1);
        assert_eq!(duration_millis(Duration::from_secs(3)), 3_000);
        assert_eq!(duration_millis(Duration::ZERO), 0);
    }

    #[test]
    fn duration_millis_saturates_beyond_u64() {
        assert_eq!(duration_millis(Duration::MAX), u64::MAX);
    }

    #[test]
    fn node_time_ms_counts_from_the_epoch() {
        let clock = ManualClock::at(UNIX_EPOCH + Duration::from_millis(1_234_567));
        assert_eq!(node_time_ms(&clock), 1_234_567);
    }

    #[test]
    fn node_time_ms_reads_zero_before_the_epoch() {
        let clock = ManualClock::at(UNIX_EPOCH - Duration::from_secs(1));
        assert_eq!(node_time_ms(&clock), 0);
    }
}
