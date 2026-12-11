// SPDX-License-Identifier: AGPL-3.0-only
//! The one place where the node turns time into milliseconds or epoch
//! seconds: the clock read of a request, the saturating conversion of a
//! duration and the epoch seconds of an instant. Every conversion saturates
//! instead of failing, so a value outside the representable range only makes a
//! window check refuse.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// Whole seconds since the Unix epoch at `instant`. An instant before the
/// epoch reads 0.
pub(crate) fn unix_secs(instant: SystemTime) -> u64 {
    instant
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

/// [`unix_secs`] as a signed value for the stores that keep seconds as
/// `i64`; a count above `i64::MAX` (no `SystemTime` reaches it) reads 0.
pub(crate) fn unix_secs_signed(instant: SystemTime) -> i64 {
    i64::try_from(unix_secs(instant)).unwrap_or(0)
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

    #[test]
    fn unix_secs_is_zero_at_the_epoch() {
        assert_eq!(unix_secs(UNIX_EPOCH), 0);
    }

    #[test]
    fn unix_secs_truncates_to_whole_seconds_from_the_epoch() {
        let instant = UNIX_EPOCH + Duration::from_millis(1_761_140_123_999);
        assert_eq!(unix_secs(instant), 1_761_140_123);
    }

    #[test]
    fn unix_secs_reads_zero_before_the_epoch() {
        assert_eq!(unix_secs(UNIX_EPOCH - Duration::from_secs(5)), 0);
    }

    #[test]
    fn unix_secs_signed_keeps_a_far_future_instant() {
        let far = UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX) * 1_000);
        assert_eq!(unix_secs_signed(far), 4_294_967_295_000);
    }
}
