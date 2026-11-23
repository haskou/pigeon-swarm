// SPDX-License-Identifier: AGPL-3.0-only
//! The seconds of a clock, on fixed instants: whole seconds below the second,
//! the epoch itself as the time 0, and a clock before 1970 as an error.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::error::CryptoError;
use pigeon_platform::clock::FixedClock;

use super::unix_seconds;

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
