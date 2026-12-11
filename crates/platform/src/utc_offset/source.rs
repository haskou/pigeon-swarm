// SPDX-License-Identifier: AGPL-3.0-only
//! The per-target reading of the system time zone: whole seconds east of UTC,
//! or `None` when this target gives no zone or the instant cannot be placed.

use std::time::SystemTime;

/// The offset of the system time zone at `instant`, in seconds east of UTC.
#[cfg(not(target_arch = "wasm32"))]
pub(super) fn system_offset_seconds(instant: SystemTime) -> Option<i32> {
    let timestamp = jiff::Timestamp::try_from(instant).ok()?;
    let zone = jiff::tz::TimeZone::system();
    if zone.is_unknown() {
        return None;
    }
    Some(zone.to_offset(timestamp).seconds())
}

/// The offset of the browser's time zone at `instant`, in seconds east of UTC.
#[cfg(target_arch = "wasm32")]
pub(super) fn system_offset_seconds(instant: SystemTime) -> Option<i32> {
    let millis = match instant.duration_since(std::time::UNIX_EPOCH) {
        Ok(after) => after.as_secs_f64() * 1000.0,
        Err(before) => -before.duration().as_secs_f64() * 1000.0,
    };
    let date = js_sys::Date::new(&js_sys::wasm_bindgen::JsValue::from_f64(millis));
    // `getTimezoneOffset` counts minutes west of UTC and is NaN for an invalid date.
    let seconds_east = (-date.get_timezone_offset() * 60.0).round();
    // The bound check keeps the cast exact; a NaN fails it too.
    if seconds_east.abs() <= f64::from(super::MAX_OFFSET_SECONDS) {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the cast runs only after the 18-hour bound check, which a NaN fails"
        )]
        Some(seconds_east as i32)
    } else {
        None
    }
}
