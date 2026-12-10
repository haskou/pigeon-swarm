// SPDX-License-Identifier: AGPL-3.0-only
//! The one read of the wall clock of the workspace (ADR 0004 section 4):
//! native targets call `std::time::SystemTime::now`; `wasm32` (the browser)
//! reads JavaScript `Date.now()`, because `SystemTime::now` panics on
//! `wasm32-unknown-unknown` (ADR 0005, row W3). `pigeon-platform` wraps it in
//! its `SystemClock`, the clock every other crate is given.
//! `crates/fsio/clippy.toml` forbids `SystemTime::now`; the one `expect` below
//! is the allowed site and the negative control of that row.

use std::time::SystemTime;

/// The current wall-clock time of the device, on every supported target. It
/// can jump when the device clock is changed; it never panics.
#[must_use]
pub fn system_time() -> SystemTime {
    #[cfg(not(target_arch = "wasm32"))]
    {
        #[expect(
            clippy::disallowed_methods,
            reason = "the one allowed SystemTime::now call site (ADR 0004 section 4); an \
                      unfulfilled expectation fails the lint run when the row stops firing"
        )]
        let now = SystemTime::now();
        now
    }
    // The browser clock: `SystemTime::now` panics on `wasm32-unknown-unknown`.
    #[cfg(target_arch = "wasm32")]
    {
        browser_time::from_epoch_millis(js_sys::Date::now())
    }
}

/// Conversion of a JavaScript time value to a [`SystemTime`].
///
/// It is compiled natively under `cfg(test)` too, so its edge cases are tested
/// on the host and not only in a browser.
#[cfg(any(test, target_arch = "wasm32"))]
mod browser_time {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    /// The largest time value ECMAScript represents, in milliseconds from the
    /// epoch (ECMA-262, abstract operation `TimeClip`). It is below 2^53, so
    /// every integral value up to it is exact in an `f64`.
    const MAX_TIME_VALUE_MILLIS: f64 = 8.64e15;

    /// Converts `Date.now()` (milliseconds since the Unix epoch) to a
    /// [`SystemTime`], dropping any fraction of a millisecond.
    ///
    /// `Date.now()` always returns an integral value in range, so the fallback
    /// is never taken in a browser. A value before the epoch, `NaN` or one past
    /// [`MAX_TIME_VALUE_MILLIS`] gives [`UNIX_EPOCH`]: [`super::system_time`]
    /// cannot fail and the epoch is the earliest instant `SystemTime` can hold
    /// on `wasm32-unknown-unknown`.
    pub(super) fn from_epoch_millis(millis: f64) -> SystemTime {
        if !(0.0..=MAX_TIME_VALUE_MILLIS).contains(&millis) {
            return UNIX_EPOCH;
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "the range check above keeps the value in 0..=8.64e15, exact in both types"
        )]
        let whole_millis = millis.trunc() as u64;
        UNIX_EPOCH
            .checked_add(Duration::from_millis(whole_millis))
            .unwrap_or(UNIX_EPOCH)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::browser_time;

    #[test]
    fn a_browser_time_value_keeps_its_milliseconds() {
        let time = browser_time::from_epoch_millis(1_700_000_000_123.0);
        assert_eq!(time, UNIX_EPOCH + Duration::from_millis(1_700_000_000_123));
    }

    #[test]
    fn a_browser_time_value_drops_the_fraction_of_a_millisecond() {
        let time = browser_time::from_epoch_millis(1_700_000_000_123.9);
        assert_eq!(time, UNIX_EPOCH + Duration::from_millis(1_700_000_000_123));
    }

    #[test]
    fn the_largest_browser_time_value_is_converted_exactly() {
        let time = browser_time::from_epoch_millis(8.64e15);
        let since_epoch = time.duration_since(UNIX_EPOCH).expect("after the epoch");
        assert_eq!(since_epoch.as_millis(), 8_640_000_000_000_000);
    }

    #[test]
    fn a_browser_time_value_outside_the_ecmascript_range_gives_the_epoch() {
        for invalid in [
            -1.0,
            -0.5,
            8.64e15 + 1.0,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert_eq!(
                browser_time::from_epoch_millis(invalid),
                UNIX_EPOCH,
                "{invalid}"
            );
        }
    }
}
