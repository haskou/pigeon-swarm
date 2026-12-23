// SPDX-License-Identifier: AGPL-3.0-only
//! The time of a message, from the milliseconds the account library stored
//! with it: the clock in the head of a message and the day line over the
//! first message of a day, as the values of a message ([`Clock`], [`Day`]),
//! how a row of the list of chats says the day ([`RowDay`]), and when a
//! message request came ([`Received`]).
//! Both in the local time of the device: the caller passes the UTC offset of
//! the message instant (read through the platform port, daylight saving
//! included), and the model reads no clock and no time zone. The names of the
//! days and months, the order and the 12 or 24 hour form are the message's.

use pigeon_platform::utc_offset::UtcOffset;

use crate::text::arguments::{Clock, Date, Day, MonthDay, Weekday};

/// The milliseconds of one day.
const DAY_MS: u64 = 86_400_000;
/// The milliseconds of one minute.
const MINUTE_MS: u64 = 60_000;

/// The wall-clock milliseconds since 1 January 1970 00:00 of `time_ms` (UTC
/// milliseconds) in a zone `offset` east of UTC. An instant that the offset
/// moves before 1970 reads as the start of 1970.
fn local_ms(time_ms: u64, offset: UtcOffset) -> u64 {
    let shift = u64::from(offset.seconds().unsigned_abs()) * 1_000;
    if offset.seconds() < 0 {
        time_ms.saturating_sub(shift)
    } else {
        time_ms.saturating_add(shift)
    }
}

/// The day `time_ms` falls on in the zone `offset`, counted from 1 January
/// 1970 of that zone.
#[must_use]
pub fn day_number(time_ms: u64, offset: UtcOffset) -> u64 {
    local_ms(time_ms, offset) / DAY_MS
}

/// The clock of `time_ms` in the zone `offset`, for the message
/// `crate::text::shell::time::CLOCK`: the hour and the minute.
#[must_use]
pub fn clock(time_ms: u64, offset: UtcOffset) -> Clock {
    let minutes = (local_ms(time_ms, offset) % DAY_MS) / MINUTE_MS;
    Clock::new(
        u8::try_from(minutes / 60).unwrap_or(23),
        u8::try_from(minutes % 60).unwrap_or(59),
    )
}

/// The day of `time_ms` in the zone `offset`, for the message
/// `crate::text::shell::time::DAY`: the weekday (1 is Monday), the day of the
/// month, the month (1 is January) and the year.
#[must_use]
pub fn day_line(time_ms: u64, offset: UtcOffset) -> Day {
    let days = day_number(time_ms, offset);
    let (year, month, day) = civil(days);
    Day {
        // 1 January 1970 was a Thursday: the fourth day from Monday.
        weekday: (days + 3) % 7 + 1,
        day,
        month,
        year,
    }
}

/// How a row of the list of chats says when its newest message came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowDay {
    /// Today: the clock says it.
    Today,
    /// The day before today.
    Yesterday,
    /// Two to six days before today.
    Weekday(Weekday),
    /// Another day of the year of today.
    Date(MonthDay),
    /// A day of another year, or a day beside a today that is not known.
    DateWithYear(Date),
}

/// How a row says the day of `time_ms` in the zone `offset`, when `today` is
/// the local day of now ([`day_number`]). It counts days of the calendar, not
/// hours. Seven days ago is a date, since its weekday is the one of today, and
/// so is a day after today.
#[must_use]
pub fn row_day(time_ms: u64, offset: UtcOffset, today: Option<u64>) -> RowDay {
    let Day {
        weekday,
        day,
        month,
        year,
    } = day_line(time_ms, offset);
    let ago = today.and_then(|today| today.checked_sub(day_number(time_ms, offset)));
    match ago {
        Some(0) => RowDay::Today,
        Some(1) => RowDay::Yesterday,
        Some(2..=6) => RowDay::Weekday(Weekday { weekday }),
        Some(_) | None if today.is_some_and(|today| civil(today).0 == year) => {
            RowDay::Date(MonthDay { day, month })
        }
        Some(_) | None => RowDay::DateWithYear(Date { day, month, year }),
    }
}

/// When a message request was first seen, as the words beside it say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    /// The day it is now.
    Today(Clock),
    /// The day before.
    Yesterday(Clock),
    /// Any other day, also one that is ahead after the clock was set back.
    On(Day),
}

/// When `seen_ms` was in the zone `offset`, when `today` is the local day of
/// now: today and yesterday as [`row_day`] counts them.
#[must_use]
pub fn received(seen_ms: u64, offset: UtcOffset, today: Option<u64>) -> Received {
    match row_day(seen_ms, offset, today) {
        RowDay::Today => Received::Today(clock(seen_ms, offset)),
        RowDay::Yesterday => Received::Yesterday(clock(seen_ms, offset)),
        RowDay::Weekday(_) | RowDay::Date(_) | RowDay::DateWithYear(_) => {
            Received::On(day_line(seen_ms, offset))
        }
    }
}

/// The year, the month (1 to 12) and the day of the month of the day `days`
/// after 1 January 1970, in the proleptic Gregorian calendar (the days-to-
/// civil method of Howard Hinnant).
const fn civil(days: u64) -> (u64, u64, u64) {
    // Days from 1 March of the year 0, so a leap day ends its year.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let of_era = shifted - era * 146_097;
    let year_of_era = (of_era - of_era / 1_460 + of_era / 36_524 - of_era / 146_096) / 365;
    let of_year = of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * of_year + 2) / 153;
    let day = of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}
