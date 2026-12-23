// SPDX-License-Identifier: AGPL-3.0-only
//! The time of a message: pure arithmetic on the stored milliseconds and the
//! offset of the zone it is shown in.

use pigeon_platform::utc_offset::UtcOffset;

use crate::model::shell::time::{Received, RowDay, clock, day_line, day_number, received, row_day};
use crate::test_probes::english;
use crate::text::arguments::Date;
use crate::text::shell::time as keys;
use crate::text::{Language, Texts};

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

/// One day.
const DAY: u64 = 24 * 60 * MINUTE;

/// What a row says of the day of `time_ms` in the words of `texts`, when it is
/// `now_ms`; `None` for today, which the clock says.
fn said_row(texts: &Texts, time_ms: u64, now_ms: u64) -> Option<String> {
    let said = match row_day(time_ms, UTC, Some(day_number(now_ms, UTC))) {
        RowDay::Today => return None,
        RowDay::Yesterday => texts.plain(keys::YESTERDAY),
        RowDay::Weekday(day) => texts.words(keys::WEEKDAY_SHORT, &day),
        RowDay::Date(day) => texts.words(keys::DATE_SHORT, &day),
        RowDay::DateWithYear(day) => texts.words(keys::DATE_YEAR_SHORT, &day),
    };
    Some(said.to_string())
}

#[test]
fn a_row_says_the_day_by_how_many_days_of_the_calendar_ago_it_was() {
    let spanish = english().in_language(Language::SPANISH);
    // Thursday, 12 November 2026, 12:00.
    let noon = NOV_12_2026 + DAY / 2;
    for (time, now, en, es) in [
        (noon, noon, None, None),
        (noon - DAY, noon, Some("Yesterday"), Some("Ayer")),
        (noon - 2 * DAY, noon, Some("Tue"), Some("mar")),
        (noon - 6 * DAY, noon, Some("Fri"), Some("vie")),
        (noon - 7 * DAY, noon, Some("5 Nov"), Some("5 nov")),
        // A day after today, by a clock that was wrong.
        (noon + DAY, noon, Some("13 Nov"), Some("13 nov")),
        (
            noon + 60 * DAY,
            noon,
            Some("11 Jan 2027"),
            Some("11 ene 2027"),
        ),
        // Two minutes over midnight are a day of the calendar.
        (
            NOV_12_2026 - MINUTE,
            NOV_12_2026 + MINUTE,
            Some("Yesterday"),
            Some("Ayer"),
        ),
        // 30 and 20 December seen on 2 January.
        (
            DEC_31_2026 - DAY,
            DEC_31_2026 + 2 * DAY,
            Some("Wed"),
            Some("mié"),
        ),
        (
            DEC_31_2026 - 11 * DAY,
            DEC_31_2026 + 2 * DAY,
            Some("20 Dec 2026"),
            Some("20 dic 2026"),
        ),
    ] {
        let said = said_row(&english(), time, now);
        assert_eq!(said.as_deref(), en, "{time} at {now}");
        assert_eq!(
            said_row(&spanish, time, now).as_deref(),
            es,
            "{time} at {now}"
        );
    }
}

#[test]
fn every_short_weekday_and_month_has_the_name_of_its_place() {
    let spanish = english().in_language(Language::SPANISH);
    let joined = |parts: Vec<String>| parts.join(" ");
    // Monday, 2 to Sunday, 8 November 2026, each seen three days later.
    let monday = NOV_12_2026 - 10 * DAY;
    let week = |texts: &Texts| {
        joined(
            (0..7)
                .filter_map(|n| said_row(texts, monday + n * DAY, monday + (n + 3) * DAY))
                .collect(),
        )
    };
    assert_eq!(week(&english()), "Mon Tue Wed Thu Fri Sat Sun");
    assert_eq!(week(&spanish), "lun mar mié jue vie sáb dom");
    // The first day of each month of 2026, seen on 31 December, without and
    // with its year.
    let starts = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
        .map(|n| DEC_31_2026 - 364 * DAY + n * DAY);
    let year = |texts: &Texts| {
        joined(
            starts
                .iter()
                .filter_map(|start| said_row(texts, *start, DEC_31_2026))
                .collect(),
        )
    };
    assert_eq!(
        year(&english()),
        "1 Jan 1 Feb 1 Mar 1 Apr 1 May 1 Jun 1 Jul 1 Aug 1 Sep 1 Oct 1 Nov 1 Dec"
    );
    assert_eq!(
        year(&spanish),
        "1 ene 1 feb 1 mar 1 abr 1 may 1 jun 1 jul 1 ago 1 sept 1 oct 1 nov 1 dic"
    );
    let next = |texts: &Texts| {
        joined(
            starts
                .iter()
                .filter_map(|start| said_row(texts, *start, DEC_31_2026 + 30 * DAY))
                .collect(),
        )
    };
    let with_year = |said: String| said.split(" 1 ").collect::<Vec<_>>().join(" 2026 1 ") + " 2026";
    assert_eq!(next(&english()), with_year(year(&english())));
    assert_eq!(next(&spanish), with_year(year(&spanish)));
}

#[test]
fn a_day_beside_a_today_that_is_not_known_is_a_date_with_its_year() {
    let date = Date {
        day: 12,
        month: 11,
        year: 2026,
    };
    assert_eq!(row_day(NOV_12_2026, UTC, None), RowDay::DateWithYear(date));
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

#[test]
fn a_request_was_received_today_yesterday_or_on_its_day() {
    let noon = NOV_12_2026 + 12 * 60 * MINUTE;
    let seen = |at| received(at, UTC, Some(day_number(noon, UTC)));
    assert_eq!(seen(NOV_12_2026), Received::Today(clock(NOV_12_2026, UTC)));
    let last_night = NOV_12_2026 - MINUTE;
    assert_eq!(
        seen(last_night),
        Received::Yesterday(clock(last_night, UTC))
    );
    for other in [NOV_12_2026 - 25 * 60 * MINUTE, noon + 24 * 60 * MINUTE] {
        assert_eq!(seen(other), Received::On(day_line(other, UTC)));
    }
}

#[test]
fn the_day_of_a_request_is_the_day_of_the_zone_it_is_read_in() {
    // 23:30 UTC on the 11th is the 12th two hours east.
    let seen = NOV_12_2026 - 30 * MINUTE;
    let now = NOV_12_2026 + 60 * MINUTE;
    let east = zone(120);
    assert_eq!(
        received(seen, east, Some(day_number(now, east))),
        Received::Today(clock(seen, east))
    );
    assert_eq!(
        received(seen, UTC, Some(day_number(now, UTC))),
        Received::Yesterday(clock(seen, UTC))
    );
}
