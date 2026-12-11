// SPDX-License-Identifier: AGPL-3.0-only
//! The time of a message, from the milliseconds the account library stored
//! with it: the clock in the head of a message and the day line over the
//! first message of a day. Both in the local time of the device: the caller
//! passes the UTC offset of the message instant (read through the platform
//! port, daylight saving included), and the model reads no clock and no time
//! zone.

use pigeon_platform::utc_offset::UtcOffset;

/// The milliseconds of one day.
const DAY_MS: u64 = 86_400_000;
/// The milliseconds of one minute.
const MINUTE_MS: u64 = 60_000;

/// The names of the days, from Monday.
const WEEKDAYS: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];

/// The names of the months, from January.
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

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

/// The clock of `time_ms` in the zone `offset`: `HH:MM`.
#[must_use]
pub fn clock(time_ms: u64, offset: UtcOffset) -> String {
    let minutes = (local_ms(time_ms, offset) % DAY_MS) / MINUTE_MS;
    format!("{:02}:{:02}", minutes / 60, minutes % 60)
}

/// The day line of `time_ms` in the zone `offset`: `Thursday, 12 November
/// 2026`.
#[must_use]
pub fn day_line(time_ms: u64, offset: UtcOffset) -> String {
    let days = day_number(time_ms, offset);
    // 1 January 1970 was a Thursday: the fourth day from Monday.
    let weekday = WEEKDAYS
        .get(usize::try_from((days + 3) % 7).unwrap_or(0))
        .copied()
        .unwrap_or_default();
    let (year, month, day) = civil(days);
    let month = MONTHS
        .get(usize::try_from(month.saturating_sub(1)).unwrap_or(0))
        .copied()
        .unwrap_or_default();
    format!("{weekday}, {day} {month} {year}")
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
