// SPDX-License-Identifier: AGPL-3.0-only
//! The per-target reading of the system time zone: whole seconds east of UTC,
//! or `None` when this target gives no zone or the instant cannot be placed.
//! The browser reading is one expression of `local_utc_offset` over
//! [`browser_date`].

/// The offset of the system time zone at `instant`, in seconds east of UTC.
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn system_offset_seconds(instant: std::time::SystemTime) -> Option<i32> {
    let timestamp = jiff::Timestamp::try_from(instant).ok()?;
    let zone = jiff::tz::TimeZone::system();
    if zone.is_unknown() {
        return None;
    }
    Some(zone.to_offset(timestamp).seconds())
}

/// Conversions between an instant or an offset and the numbers of a JavaScript
/// `Date`, compiled natively under `cfg(test)` too so their edge cases are
/// tested on the host.
#[cfg(any(test, target_arch = "wasm32"))]
pub(super) mod browser_date {
    use std::time::{SystemTime, UNIX_EPOCH};

    /// The time value of `instant`: milliseconds since the Unix epoch, negative
    /// before it, keeping the fraction.
    pub(in crate::utc_offset) fn time_value(instant: SystemTime) -> f64 {
        match instant.duration_since(UNIX_EPOCH) {
            Ok(after) => after.as_secs_f64() * 1_000.0,
            Err(before) => -before.duration().as_secs_f64() * 1_000.0,
        }
    }

    /// The seconds east of UTC for `minutes_west`, the answer of
    /// `getTimezoneOffset` (minutes west of UTC, `NaN` for an invalid date), or
    /// `None` beyond the bound of an offset.
    pub(in crate::utc_offset) fn seconds_east(minutes_west: f64) -> Option<i32> {
        let seconds = (-minutes_west * 60.0).round();
        // The bound check keeps the cast exact; a NaN fails it too.
        if seconds.abs() <= f64::from(crate::utc_offset::MAX_OFFSET_SECONDS) {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the cast runs only after the 18-hour bound check, which a NaN fails"
            )]
            Some(seconds as i32)
        } else {
            None
        }
    }
}
