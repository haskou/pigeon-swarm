// SPDX-License-Identifier: AGPL-3.0-only
//! The time of a message: pure arithmetic on the stored milliseconds, in UTC.

use crate::model::shell::time::{clock, day_line, day_number};

/// 12 November 2026, 00:00 UTC.
const NOV_12_2026: u64 = 1_794_441_600_000;
/// 29 February 2028, 00:00 UTC.
const LEAP_DAY_2028: u64 = 1_835_395_200_000;
/// 31 December 2026, 00:00 UTC.
const DEC_31_2026: u64 = 1_798_675_200_000;
/// One minute.
const MINUTE: u64 = 60_000;

#[test]
fn the_epoch_is_a_thursday_at_midnight() {
    assert_eq!(clock(0), "00:00 UTC");
    assert_eq!(day_line(0), "Thursday, 1 January 1970 (UTC)");
    assert_eq!(day_number(0), 0);
}

#[test]
fn a_day_of_the_design_reads_as_drawn_with_its_year_and_zone() {
    let evening = NOV_12_2026 + (17 * 60 + 55) * MINUTE;
    assert_eq!(clock(evening), "17:55 UTC");
    assert_eq!(day_line(evening), "Thursday, 12 November 2026 (UTC)");
}

#[test]
fn a_leap_day_is_a_day_of_its_own() {
    assert_eq!(day_line(LEAP_DAY_2028), "Tuesday, 29 February 2028 (UTC)");
    assert_eq!(
        day_line(LEAP_DAY_2028 - 1),
        "Monday, 28 February 2028 (UTC)"
    );
    assert_eq!(
        day_line(LEAP_DAY_2028 + 24 * 60 * MINUTE),
        "Wednesday, 1 March 2028 (UTC)"
    );
}

#[test]
fn the_last_minute_of_a_year_and_the_first_of_the_next() {
    let last = DEC_31_2026 + (23 * 60 + 59) * MINUTE;
    assert_eq!(clock(last), "23:59 UTC");
    assert_eq!(day_line(last), "Thursday, 31 December 2026 (UTC)");
    let next = last + MINUTE;
    assert_eq!(clock(next), "00:00 UTC");
    assert_eq!(day_line(next), "Friday, 1 January 2027 (UTC)");
    assert_eq!(day_number(next), day_number(last) + 1);
}

#[test]
fn seconds_never_round_the_minute_up() {
    assert_eq!(clock(NOV_12_2026 + 59_999), "00:00 UTC");
}
