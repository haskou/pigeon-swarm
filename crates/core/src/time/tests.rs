// SPDX-License-Identifier: AGPL-3.0-only
//! The rounding and the saturation of the conversions between seconds and milliseconds.

use super::*;

#[test]
fn a_time_in_milliseconds_falls_in_the_second_it_started() {
    assert_eq!(seconds_of(0), 0);
    assert_eq!(seconds_of(999), 0);
    assert_eq!(seconds_of(1_000), 1);
    assert_eq!(seconds_of(1_999), 1);
    assert_eq!(seconds_of(u64::MAX), u64::MAX / 1_000);
}

#[test]
fn a_second_starts_at_its_thousandth_millisecond_and_saturates() {
    assert_eq!(ms_of(0), 0);
    assert_eq!(ms_of(7), 7_000);
    assert_eq!(ms_of(u64::MAX / 1_000), u64::MAX / 1_000 * 1_000);
    assert_eq!(ms_of(u64::MAX / 1_000 + 1), u64::MAX);
    assert_eq!(ms_of(u64::MAX), u64::MAX);
}

#[test]
fn a_second_ends_at_its_last_millisecond_and_saturates() {
    assert_eq!(end_of_second_ms(0), 999);
    assert_eq!(end_of_second_ms(7), 7_999);
    assert_eq!(seconds_of(end_of_second_ms(7)), 7);
    assert_eq!(end_of_second_ms(u64::MAX / 1_000), u64::MAX);
    assert_eq!(end_of_second_ms(u64::MAX), u64::MAX);
}

#[test]
fn a_duration_counts_whole_milliseconds_and_saturates_at_the_largest_u64() {
    assert_eq!(duration_ms(Duration::ZERO), 0);
    assert_eq!(duration_ms(Duration::from_micros(1_999)), 1);
    assert_eq!(duration_ms(Duration::from_secs(3)), 3_000);
    assert_eq!(duration_ms(Duration::from_millis(u64::MAX)), u64::MAX);
    assert_eq!(
        duration_ms(Duration::from_millis(u64::MAX) + Duration::from_millis(1)),
        u64::MAX
    );
    assert_eq!(duration_ms(Duration::MAX), u64::MAX);
}
