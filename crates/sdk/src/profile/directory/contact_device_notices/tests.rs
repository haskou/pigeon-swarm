// SPDX-License-Identifier: AGPL-3.0-only
//! The display-only time of a notice (ADR 0027 section 2.4): it reads the
//! seconds of a clock and answers 0 where the clock helper refuses the time.

use std::time::{Duration, UNIX_EPOCH};

use pigeon_crypto::error::CryptoError;
use pigeon_platform::clock::FixedClock;

use super::notice_seconds;
use crate::profile::wall_clock::unix_seconds;

/// Kills: a clock before 1970 that refuses the notice instead of reading 0, a
/// time that reads 0 on a clock that works, and the two answers that agree for
/// the clock before 1970 (the helper refuses it, the notice shows 0).
#[test]
fn a_notice_reads_zero_on_a_clock_before_1970_where_the_clock_helper_refuses_it() {
    let before_1970 = FixedClock::at(UNIX_EPOCH - Duration::from_secs(1));
    let in_2026 = FixedClock::at(UNIX_EPOCH + Duration::from_millis(1_790_000_000_999));

    assert_eq!(notice_seconds(&before_1970), 0);
    assert_eq!(
        unix_seconds(&before_1970),
        Err(CryptoError::ClockBeforeEpoch)
    );
    assert_eq!(notice_seconds(&in_2026), 1_790_000_000);
}
