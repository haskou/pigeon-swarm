// SPDX-License-Identifier: AGPL-3.0-only
//! The time of a message: pure arithmetic on the stored milliseconds and the
//! offset of the zone it is shown in.

use pigeon_platform::utc_offset::UtcOffset;

use crate::model::shell::time::{clock, day_line, day_number};
use crate::test_probes::english;
use crate::text::shell::time as keys;

/// The clock as the English message says it.
fn said_clock(time_ms: u64, offset: UtcOffset) -> String {
    english()
        .words(keys::CLOCK, &clock(time_ms, offset))
        .to_string()
}

/// The day line as the English message says it.
fn said_day(time_ms: u64, offset: UtcOffset) -> String {
    english()
        .words(keys::DAY, &day_line(time_ms, offset))
        .to_string()
}

/// 12 November 2026, 00:00 UTC.
const NOV_12_2026: u64 = 1_794_441_600_000;
/// 29 February 2028, 00:00 UTC.
const LEAP_DAY_2028: u64 = 1_835_395_200_000;
/// 31 December 2026, 00:00 UTC.
const DEC_31_2026: u64 = 1_798_675_200_000;
/// One minute.
const MINUTE: u64 = 60_000;
/// No offset.
const UTC: UtcOffset = UtcOffset::UTC;

/// The zone `minutes` east of UTC (west when negative).
fn zone(minutes: i32) -> UtcOffset {
    UtcOffset::from_seconds(minutes * 60).expect("a zone within 18 hours")
}

#[test]
fn the_epoch_is_a_thursday_at_midnight() {
    assert_eq!(said_clock(0, UTC), "00:00");
    assert_eq!(said_day(0, UTC), "Thursday, 1 January 1970");
    assert_eq!(day_number(0, UTC), 0);
}

#[test]
fn a_day_of_the_design_reads_as_drawn_with_its_year() {
    let evening = NOV_12_2026 + (17 * 60 + 55) * MINUTE;
    assert_eq!(said_clock(evening, UTC), "17:55");
    assert_eq!(said_day(evening, UTC), "Thursday, 12 November 2026");
}

#[test]
fn a_leap_day_is_a_day_of_its_own() {
    assert_eq!(said_day(LEAP_DAY_2028, UTC), "Tuesday, 29 February 2028");
    assert_eq!(said_day(LEAP_DAY_2028 - 1, UTC), "Monday, 28 February 2028");
    assert_eq!(
        said_day(LEAP_DAY_2028 + 24 * 60 * MINUTE, UTC),
        "Wednesday, 1 March 2028"
    );
}

#[test]
fn the_last_minute_of_a_year_and_the_first_of_the_next() {
    let last = DEC_31_2026 + (23 * 60 + 59) * MINUTE;
    assert_eq!(said_clock(last, UTC), "23:59");
    assert_eq!(said_day(last, UTC), "Thursday, 31 December 2026");
    let next = last + MINUTE;
    assert_eq!(said_clock(next, UTC), "00:00");
    assert_eq!(said_day(next, UTC), "Friday, 1 January 2027");
    assert_eq!(day_number(next, UTC), day_number(last, UTC) + 1);
}

#[test]
fn seconds_never_round_the_minute_up() {
    assert_eq!(said_clock(NOV_12_2026 + 59_999, UTC), "00:00");
}

#[test]
fn an_offset_east_moves_the_clock_and_the_day_past_midnight() {
    // 23:30 UTC on 12 November is 05:00 on 13 November in UTC+5:30.
    let late = NOV_12_2026 + (23 * 60 + 30) * MINUTE;
    let india = zone(5 * 60 + 30);
    assert_eq!(said_clock(late, india), "05:00");
    assert_eq!(said_day(late, india), "Friday, 13 November 2026");
    assert_eq!(day_number(late, india), day_number(late, UTC) + 1);
}

#[test]
fn an_offset_west_moves_the_clock_and_the_day_before_midnight() {
    // 02:15 UTC on 12 November is 21:15 on 11 November in UTC-5.
    let early = NOV_12_2026 + (2 * 60 + 15) * MINUTE;
    let west = zone(-5 * 60);
    assert_eq!(said_clock(early, west), "21:15");
    assert_eq!(said_day(early, west), "Wednesday, 11 November 2026");
    assert_eq!(day_number(early, west) + 1, day_number(early, UTC));
}

#[test]
fn an_offset_that_keeps_the_day_changes_only_the_clock() {
    let noon = NOV_12_2026 + 12 * 60 * MINUTE;
    assert_eq!(said_clock(noon, zone(60)), "13:00");
    assert_eq!(said_day(noon, zone(60)), said_day(noon, UTC));
}

#[test]
fn an_offset_carries_into_a_new_year_and_a_leap_day() {
    let last = DEC_31_2026 + (23 * 60 + 59) * MINUTE;
    assert_eq!(said_day(last, zone(2 * 60)), "Friday, 1 January 2027");
    assert_eq!(
        said_day(LEAP_DAY_2028 - MINUTE, zone(60)),
        "Tuesday, 29 February 2028"
    );
}

#[test]
fn an_offset_that_would_go_before_1970_stops_at_its_start() {
    assert_eq!(said_clock(0, zone(-60)), "00:00");
    assert_eq!(said_day(0, zone(-60)), "Thursday, 1 January 1970");
}

#[test]
fn the_widest_offsets_move_the_clock_by_whole_hours() {
    assert_eq!(
        said_clock(NOV_12_2026 + 12 * 60 * MINUTE, zone(14 * 60)),
        "02:00"
    );
    assert_eq!(
        said_clock(NOV_12_2026 + 12 * 60 * MINUTE, zone(-12 * 60)),
        "00:00"
    );
}
