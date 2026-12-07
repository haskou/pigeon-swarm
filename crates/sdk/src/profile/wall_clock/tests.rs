// SPDX-License-Identifier: AGPL-3.0-only
//! The seconds of a clock, on fixed instants: whole seconds below the second,
//! the epoch itself as the time 0, a clock before 1970 as an error or as 0,
//! and the saturating millisecond count of a duration.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::error::CryptoError;
use pigeon_platform::clock::FixedClock;

use super::{duration_ms, seconds_or_zero, unix_seconds};

#[test]
fn the_time_is_read_in_whole_seconds_and_a_clock_before_1970_is_refused_never_zero() {
    let at = |instant| FixedClock::at(instant);
    assert_eq!(
        unix_seconds(&at(UNIX_EPOCH + Duration::from_millis(1_800_000_000_999))),
        Ok(1_800_000_000)
    );
    assert_eq!(
        unix_seconds(&at(UNIX_EPOCH)),
        Ok(0),
        "the epoch itself is a time"
    );
    assert_eq!(
        unix_seconds(&at(UNIX_EPOCH - Duration::from_secs(1))),
        Err(CryptoError::ClockBeforeEpoch)
    );
}

/// Kills: a clock before 1970 that is refused instead of reading 0, a time
/// that reads 0 on a clock that works, and the two answers that agree for the
/// clock before 1970 (`unix_seconds` refuses it, `seconds_or_zero` reads 0).
#[test]
fn seconds_or_zero_reads_zero_before_1970_and_the_seconds_otherwise() {
    let before_1970 = FixedClock::at(UNIX_EPOCH - Duration::from_secs(1));
    let in_2026 = FixedClock::at(UNIX_EPOCH + Duration::from_millis(1_790_000_000_999));

    assert_eq!(seconds_or_zero(&before_1970), 0);
    assert_eq!(
        unix_seconds(&before_1970),
        Err(CryptoError::ClockBeforeEpoch)
    );
    assert_eq!(seconds_or_zero(&in_2026), 1_790_000_000);
}

/// Kills: a saturation that wraps or truncates, and a millisecond count that
/// reads whole seconds.
#[test]
fn duration_ms_counts_milliseconds_and_saturates_at_the_largest_u64() {
    assert_eq!(duration_ms(Duration::from_micros(1_999)), 1);
    assert_eq!(duration_ms(Duration::from_secs(3)), 3_000);
    assert_eq!(duration_ms(Duration::MAX), u64::MAX);
}
